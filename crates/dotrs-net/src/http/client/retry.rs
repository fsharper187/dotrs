use core::time::Duration;
use dotrs_async::{CancellationToken, Task};
use dotrs_core::System::IO::{IoError, IoErrorKind};
use dotrs_core::System::UtcDateTime;

use super::HttpClient;
use super::pool::{
    ActiveConnection, CancellableHttpStream, PoolKey, drain_redirect_conn_sync,
    drain_redirect_conn_with_token_async, duration_to_micros, remaining_timeout,
    should_retry_after_read_error,
};
use super::proxy::OpenOutcome;
use crate::http::http1::{
    RequestWriteOptions, read_body_from_head_async, read_body_from_head_sync, read_response_head,
    read_response_head_async, write_request_with_options,
    write_request_with_options_with_token_async,
};
use crate::http::{
    HttpError, HttpHeaders, HttpMethod, HttpRequestMessage, HttpResponseHead, HttpResponseMessage,
    HttpResult, HttpStatusCode, StreamContent,
};

const DEFAULT_INITIAL_BACKOFF_MS: u64 = 200;
const DEFAULT_MAX_BACKOFF_SECS: u64 = 5;
const DEFAULT_MAX_RETRIES: usize = 3;

/// 一時的ネットワーク障害や 429 / 503 応答に対する最小リトライポリシー
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpRetryPolicy {
    pub max_retries: usize,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub retry_non_idempotent: bool,
    pub respect_retry_after: bool,
}

impl Default for HttpRetryPolicy {
    fn default() -> Self {
        Self::none()
    }
}

impl HttpRetryPolicy {
    /// 既定のリトライ無効ポリシー（`max_retries = 0`）を返します。
    pub const fn none() -> Self {
        Self {
            max_retries: 0,
            initial_backoff: Duration::from_millis(DEFAULT_INITIAL_BACKOFF_MS),
            max_backoff: Duration::from_secs(DEFAULT_MAX_BACKOFF_SECS),
            retry_non_idempotent: false,
            respect_retry_after: true,
        }
    }

    /// 標準的な最小リトライポリシー（最大 3 回、初期待機 200ms、最大 5 秒、非冪等再送なし、`Retry-After` 尊重）を返します。
    pub const fn standard() -> Self {
        Self {
            max_retries: DEFAULT_MAX_RETRIES,
            initial_backoff: Duration::from_millis(DEFAULT_INITIAL_BACKOFF_MS),
            max_backoff: Duration::from_secs(DEFAULT_MAX_BACKOFF_SECS),
            retry_non_idempotent: false,
            respect_retry_after: true,
        }
    }

    pub const fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
        self
    }

    pub const fn with_initial_backoff(mut self, backoff: Duration) -> Self {
        self.initial_backoff = backoff;
        self
    }

    pub const fn with_max_backoff(mut self, backoff: Duration) -> Self {
        self.max_backoff = backoff;
        self
    }

    pub const fn with_retry_non_idempotent(mut self, retry: bool) -> Self {
        self.retry_non_idempotent = retry;
        self
    }

    pub const fn with_respect_retry_after(mut self, respect: bool) -> Self {
        self.respect_retry_after = respect;
        self
    }

    pub(super) fn can_retry_request(&self, request: &HttpRequestMessage) -> bool {
        if self.max_retries == 0 {
            return false;
        }
        if let Some(stream) = request.stream_content()
            && !stream.is_replayable()
        {
            return false;
        }
        match request.method() {
            HttpMethod::Get
            | HttpMethod::Head
            | HttpMethod::Options
            | HttpMethod::Trace
            | HttpMethod::Put
            | HttpMethod::Delete => true,
            HttpMethod::Post | HttpMethod::Patch | HttpMethod::Connect => self.retry_non_idempotent,
        }
    }

    pub(super) fn compute_retry_delay(
        &self,
        attempt: usize,
        headers: Option<&HttpHeaders>,
        deadline_micros: Option<u64>,
    ) -> Option<Duration> {
        if is_deadline_exceeded(deadline_micros) {
            return None;
        }
        let raw = if self.respect_retry_after {
            headers.and_then(parse_retry_after)
        } else {
            None
        }
        .unwrap_or_else(|| compute_exponential_backoff(self.initial_backoff, attempt, self.max_backoff));

        let clamped = raw.min(self.max_backoff);
        if let Some(dl) = deadline_micros {
            let now = dotrs_pal::now_micros();
            if now >= dl {
                return None;
            }
            let rem_micros = dl - now;
            if duration_to_micros(clamped) >= rem_micros {
                return None;
            }
        }
        Some(clamped)
    }
}

pub(super) struct HopHeadOutcome {
    pub(super) head: HttpResponseHead,
    pub(super) conn: ActiveConnection,
    pub(super) key: PoolKey,
    pub(super) want_keep_alive: bool,
    pub(super) from_connect_rejection: bool,
}

pub(super) struct HopResponseOutcome {
    pub(super) response: HttpResponseMessage,
    pub(super) from_connect_rejection: bool,
}

impl HttpClient {
    fn send_head_once_sync(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
    ) -> HttpResult<HopHeadOutcome> {
        let proxy = self.inner.resolve_proxy_for(request.uri())?;
        let key = PoolKey::from_uri_and_proxy(request.uri(), proxy.as_ref())?;
        let want_keep_alive =
            self.inner.keep_alive && request.headers().keep_alive(request.version());
        let write_opts = RequestWriteOptions {
            use_absolute_form: !key.is_https && proxy.is_some(),
            proxy_authorization: proxy.as_ref().and_then(|p| p.basic_auth()),
            strip_proxy_authorization: key.is_https || proxy.is_none(),
        };

        if let Some(mut pooled) = self.inner.checkout_connection(&key) {
            let rw_timeout = remaining_timeout(deadline_micros)?;
            if pooled.stream.apply_rw_timeout(rw_timeout).is_ok() {
                match write_request_with_options(
                    &mut pooled.stream,
                    request,
                    want_keep_alive,
                    write_opts,
                ) {
                    Ok(()) => {
                        match read_response_head(
                            &mut pooled.stream,
                            &mut pooled.read_buf,
                            request.method(),
                            &self.inner.http1_options,
                        ) {
                            Ok(head) => {
                                return Ok(HopHeadOutcome {
                                    head,
                                    conn: pooled,
                                    key,
                                    want_keep_alive,
                                    from_connect_rejection: false,
                                });
                            }
                            Err(err)
                                if pooled.read_buf.is_empty()
                                    && should_retry_after_read_error(&err)
                                    && request
                                        .stream_content()
                                        .is_none_or(StreamContent::can_open) => {}
                            Err(err) => return Err(err),
                        }
                    }
                    Err(err)
                        if !err.is_timeout()
                            && !err.is_canceled()
                            && request
                                .stream_content()
                                .is_none_or(StreamContent::can_open) => {}
                    Err(err) => return Err(err),
                }
            }
        }

        let mut fresh = match self.inner.open_routed_connection_sync(
            &key,
            proxy.as_ref(),
            request.headers(),
            deadline_micros,
        )? {
            OpenOutcome::Connected(conn) => conn,
            #[cfg(feature = "tls")]
            OpenOutcome::ProxyRejected { head, conn } => {
                return Ok(HopHeadOutcome {
                    head,
                    conn,
                    key,
                    want_keep_alive: false,
                    from_connect_rejection: true,
                });
            }
        };

        write_request_with_options(&mut fresh.stream, request, want_keep_alive, write_opts)?;
        let head = read_response_head(
            &mut fresh.stream,
            &mut fresh.read_buf,
            request.method(),
            &self.inner.http1_options,
        )?;
        Ok(HopHeadOutcome {
            head,
            conn: fresh,
            key,
            want_keep_alive,
            from_connect_rejection: false,
        })
    }

    async fn send_head_once_with_token_async(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
        token: &CancellationToken,
    ) -> HttpResult<HopHeadOutcome> {
        if token.is_cancellation_requested() {
            return Err(HttpError::canceled());
        }
        let proxy = self.inner.resolve_proxy_for(request.uri())?;
        let key = PoolKey::from_uri_and_proxy(request.uri(), proxy.as_ref())?;
        let want_keep_alive =
            self.inner.keep_alive && request.headers().keep_alive(request.version());
        let write_opts = RequestWriteOptions {
            use_absolute_form: !key.is_https && proxy.is_some(),
            proxy_authorization: proxy.as_ref().and_then(|p| p.basic_auth()),
            strip_proxy_authorization: key.is_https || proxy.is_none(),
        };

        if let Some(mut pooled) = self.inner.checkout_connection(&key) {
            let rw_timeout = remaining_timeout(deadline_micros)?;
            if pooled.stream.apply_rw_timeout(rw_timeout).is_ok() {
                let mut wrapped = CancellableHttpStream {
                    stream: &mut pooled.stream,
                    token,
                };
                match write_request_with_options_with_token_async(
                    &mut wrapped,
                    request,
                    want_keep_alive,
                    write_opts,
                    token,
                )
                .await
                {
                    Ok(()) => {
                        match read_response_head_async(
                            &mut wrapped,
                            &mut pooled.read_buf,
                            request.method(),
                            &self.inner.http1_options,
                        )
                        .await
                        {
                            Ok(head) => {
                                return Ok(HopHeadOutcome {
                                    head,
                                    conn: pooled,
                                    key,
                                    want_keep_alive,
                                    from_connect_rejection: false,
                                });
                            }
                            Err(err)
                                if !err.is_canceled()
                                    && !err.is_timeout()
                                    && pooled.read_buf.is_empty()
                                    && should_retry_after_read_error(&err)
                                    && request
                                        .stream_content()
                                        .is_none_or(StreamContent::can_open) => {}
                            Err(err) => return Err(err),
                        }
                    }
                    Err(err)
                        if !err.is_timeout()
                            && !err.is_canceled()
                            && request
                                .stream_content()
                                .is_none_or(StreamContent::can_open) => {}
                    Err(err) => return Err(err),
                }
            }
        }

        let mut fresh = match self
            .inner
            .open_routed_connection_with_token_async(
                &key,
                proxy.as_ref(),
                request.headers(),
                deadline_micros,
                token,
            )
            .await?
        {
            OpenOutcome::Connected(conn) => conn,
            #[cfg(feature = "tls")]
            OpenOutcome::ProxyRejected { head, conn } => {
                return Ok(HopHeadOutcome {
                    head,
                    conn,
                    key,
                    want_keep_alive: false,
                    from_connect_rejection: true,
                });
            }
        };

        let mut wrapped = CancellableHttpStream {
            stream: &mut fresh.stream,
            token,
        };
        write_request_with_options_with_token_async(
            &mut wrapped,
            request,
            want_keep_alive,
            write_opts,
            token,
        )
        .await?;
        let head = read_response_head_async(
            &mut wrapped,
            &mut fresh.read_buf,
            request.method(),
            &self.inner.http1_options,
        )
        .await?;
        Ok(HopHeadOutcome {
            head,
            conn: fresh,
            key,
            want_keep_alive,
            from_connect_rejection: false,
        })
    }

    pub(super) fn send_hop_with_retry_sync(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
    ) -> HttpResult<HopResponseOutcome> {
        let policy = self.inner.retry_policy;
        let can_retry = policy.can_retry_request(request);
        let mut attempt = 0usize;

        loop {
            let attempt_res: HttpResult<HopResponseOutcome> = (|| {
                let mut outcome = self.send_head_once_sync(request, deadline_micros)?;
                let status = outcome.head.status_code;
                let (response, server_keep_alive) = read_body_from_head_sync(
                    &mut outcome.conn.stream,
                    &mut outcome.conn.read_buf,
                    outcome.head,
                    &self.inner.http1_options,
                )?;
                if !outcome.from_connect_rejection
                    && status != HttpStatusCode::REQUEST_TIMEOUT
                    && outcome.want_keep_alive
                    && server_keep_alive
                {
                    self.inner.checkin_connection(outcome.key, outcome.conn);
                }
                Ok(HopResponseOutcome {
                    response,
                    from_connect_rejection: outcome.from_connect_rejection,
                })
            })();

            match attempt_res {
                Ok(ok_outcome) => {
                    if can_retry
                        && attempt < policy.max_retries
                        && is_retryable_status(ok_outcome.response.status_code())
                        && let Some(delay) = policy.compute_retry_delay(
                            attempt,
                            Some(ok_outcome.response.headers()),
                            deadline_micros,
                        )
                    {
                        wait_backoff_sync(delay);
                        attempt += 1;
                        continue;
                    }
                    return Ok(ok_outcome);
                }
                Err(err) => {
                    if !err.is_canceled() && is_deadline_exceeded(deadline_micros) {
                        return Err(deadline_timeout_error(err));
                    }
                    if can_retry
                        && attempt < policy.max_retries
                        && is_retryable_error(&err, deadline_micros, &CancellationToken::none())
                        && let Some(delay) =
                            policy.compute_retry_delay(attempt, None, deadline_micros)
                    {
                        wait_backoff_sync(delay);
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    pub(super) async fn send_hop_with_retry_with_token_async(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
        token: &CancellationToken,
    ) -> HttpResult<HopResponseOutcome> {
        let policy = self.inner.retry_policy;
        let can_retry = policy.can_retry_request(request);
        let mut attempt = 0usize;

        loop {
            if token.is_cancellation_requested() {
                return Err(HttpError::canceled());
            }

            let attempt_res: HttpResult<HopResponseOutcome> = async {
                let mut outcome = self
                    .send_head_once_with_token_async(request, deadline_micros, token)
                    .await?;
                let status = outcome.head.status_code;
                let mut wrapped = CancellableHttpStream {
                    stream: &mut outcome.conn.stream,
                    token,
                };
                let (response, server_keep_alive) = read_body_from_head_async(
                    &mut wrapped,
                    &mut outcome.conn.read_buf,
                    outcome.head,
                    &self.inner.http1_options,
                )
                .await?;
                if !outcome.from_connect_rejection
                    && status != HttpStatusCode::REQUEST_TIMEOUT
                    && outcome.want_keep_alive
                    && server_keep_alive
                {
                    self.inner.checkin_connection(outcome.key, outcome.conn);
                }
                Ok(HopResponseOutcome {
                    response,
                    from_connect_rejection: outcome.from_connect_rejection,
                })
            }
            .await;

            match attempt_res {
                Ok(ok_outcome) => {
                    if token.is_cancellation_requested() {
                        return Err(HttpError::canceled());
                    }
                    if can_retry
                        && attempt < policy.max_retries
                        && is_retryable_status(ok_outcome.response.status_code())
                        && let Some(delay) = policy.compute_retry_delay(
                            attempt,
                            Some(ok_outcome.response.headers()),
                            deadline_micros,
                        )
                    {
                        wait_backoff_with_token_async(delay, token).await?;
                        attempt += 1;
                        continue;
                    }
                    return Ok(ok_outcome);
                }
                Err(err) => {
                    if err.is_canceled() || token.is_cancellation_requested() {
                        return Err(HttpError::canceled());
                    }
                    if is_deadline_exceeded(deadline_micros) {
                        return Err(deadline_timeout_error(err));
                    }
                    if can_retry
                        && attempt < policy.max_retries
                        && is_retryable_error(&err, deadline_micros, token)
                        && let Some(delay) =
                            policy.compute_retry_delay(attempt, None, deadline_micros)
                    {
                        wait_backoff_with_token_async(delay, token).await?;
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    pub(super) fn send_head_with_retry_sync(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
    ) -> HttpResult<HopHeadOutcome> {
        let policy = self.inner.retry_policy;
        let can_retry = policy.can_retry_request(request);
        let mut attempt = 0usize;

        loop {
            match self.send_head_once_sync(request, deadline_micros) {
                Ok(outcome) => {
                    if can_retry
                        && attempt < policy.max_retries
                        && is_retryable_status(outcome.head.status_code)
                        && let Some(delay) = policy.compute_retry_delay(
                            attempt,
                            Some(&outcome.head.headers),
                            deadline_micros,
                        )
                    {
                        if outcome.from_connect_rejection
                            || outcome.head.status_code == HttpStatusCode::REQUEST_TIMEOUT
                        {
                            drop(outcome.conn);
                        } else {
                            drain_redirect_conn_sync(
                                &self.inner,
                                &outcome.head,
                                outcome.conn,
                                outcome.key,
                                outcome.want_keep_alive,
                            );
                        }
                        wait_backoff_sync(delay);
                        attempt += 1;
                        continue;
                    }
                    return Ok(outcome);
                }
                Err(err) => {
                    if !err.is_canceled() && is_deadline_exceeded(deadline_micros) {
                        return Err(deadline_timeout_error(err));
                    }
                    if can_retry
                        && attempt < policy.max_retries
                        && is_retryable_error(&err, deadline_micros, &CancellationToken::none())
                        && let Some(delay) =
                            policy.compute_retry_delay(attempt, None, deadline_micros)
                    {
                        wait_backoff_sync(delay);
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    pub(super) async fn send_head_with_retry_with_token_async(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
        token: &CancellationToken,
    ) -> HttpResult<HopHeadOutcome> {
        let policy = self.inner.retry_policy;
        let can_retry = policy.can_retry_request(request);
        let mut attempt = 0usize;

        loop {
            if token.is_cancellation_requested() {
                return Err(HttpError::canceled());
            }

            match self
                .send_head_once_with_token_async(request, deadline_micros, token)
                .await
            {
                Ok(outcome) => {
                    if token.is_cancellation_requested() {
                        return Err(HttpError::canceled());
                    }
                    if can_retry
                        && attempt < policy.max_retries
                        && is_retryable_status(outcome.head.status_code)
                        && let Some(delay) = policy.compute_retry_delay(
                            attempt,
                            Some(&outcome.head.headers),
                            deadline_micros,
                        )
                    {
                        if outcome.from_connect_rejection
                            || outcome.head.status_code == HttpStatusCode::REQUEST_TIMEOUT
                        {
                            drop(outcome.conn);
                        } else {
                            drain_redirect_conn_with_token_async(
                                &self.inner,
                                &outcome.head,
                                outcome.conn,
                                outcome.key,
                                outcome.want_keep_alive,
                                token,
                            )
                            .await?;
                        }
                        wait_backoff_with_token_async(delay, token).await?;
                        attempt += 1;
                        continue;
                    }
                    return Ok(outcome);
                }
                Err(err) => {
                    if err.is_canceled() || token.is_cancellation_requested() {
                        return Err(HttpError::canceled());
                    }
                    if is_deadline_exceeded(deadline_micros) {
                        return Err(deadline_timeout_error(err));
                    }
                    if can_retry
                        && attempt < policy.max_retries
                        && is_retryable_error(&err, deadline_micros, token)
                        && let Some(delay) =
                            policy.compute_retry_delay(attempt, None, deadline_micros)
                    {
                        wait_backoff_with_token_async(delay, token).await?;
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }
}

fn is_retryable_status(status: HttpStatusCode) -> bool {
    matches!(
        status,
        HttpStatusCode::REQUEST_TIMEOUT
            | HttpStatusCode::TOO_MANY_REQUESTS
            | HttpStatusCode::BAD_GATEWAY
            | HttpStatusCode::SERVICE_UNAVAILABLE
            | HttpStatusCode::GATEWAY_TIMEOUT
    )
}

fn is_deadline_exceeded(deadline_micros: Option<u64>) -> bool {
    deadline_micros.is_some_and(|dl| dotrs_pal::now_micros() >= dl)
}

fn deadline_timeout_error(err: HttpError) -> HttpError {
    if err.is_timeout() {
        err
    } else {
        HttpError::Io(IoError::new(
            IoErrorKind::TimedOut,
            "HTTP リクエストがタイムアウトしました",
        ))
    }
}

fn is_retryable_error(
    err: &HttpError,
    deadline_micros: Option<u64>,
    token: &CancellationToken,
) -> bool {
    if err.is_canceled() || token.is_cancellation_requested() || is_deadline_exceeded(deadline_micros)
    {
        return false;
    }
    match err {
        HttpError::ConnectionClosed => true,
        HttpError::Io(io_err) => matches!(
            io_err.kind(),
            IoErrorKind::ConnectionReset
                | IoErrorKind::ConnectionAborted
                | IoErrorKind::ConnectionRefused
                | IoErrorKind::NotConnected
                | IoErrorKind::BrokenPipe
                | IoErrorKind::UnexpectedEof
                | IoErrorKind::TimedOut
        ),
        _ => false,
    }
}

fn parse_retry_after(headers: &HttpHeaders) -> Option<Duration> {
    let raw = headers.get("Retry-After")?.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        return Some(match raw.parse::<u64>() {
            Ok(secs) => Duration::from_secs(secs),
            Err(_) => Duration::MAX,
        });
    }
    let target = UtcDateTime::parse_http_date(raw)?;
    let diff_nanos = target.unix_nanos().saturating_sub(UtcDateTime::now().unix_nanos());
    if diff_nanos <= 0 {
        return Some(Duration::ZERO);
    }
    Some(
        u64::try_from(diff_nanos)
            .map(Duration::from_nanos)
            .unwrap_or(Duration::MAX),
    )
}

fn compute_exponential_backoff(initial: Duration, attempt: usize, max_backoff: Duration) -> Duration {
    if initial.is_zero() || max_backoff.is_zero() {
        return Duration::ZERO;
    }
    let mut cur = initial.min(max_backoff);
    for _ in 0..attempt.min(30) {
        if cur >= max_backoff {
            return max_backoff;
        }
        cur = cur.saturating_add(cur);
    }
    cur.min(max_backoff)
}

fn wait_backoff_sync(delay: Duration) {
    if delay.is_zero() {
        return;
    }
    let mut rem_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX).max(1);
    while rem_ms > 0 {
        let step = rem_ms.min(u32::MAX as u64) as u32;
        dotrs_pal::sleep_ms(step);
        rem_ms = rem_ms.saturating_sub(step as u64);
    }
}

async fn wait_backoff_with_token_async(
    delay: Duration,
    token: &CancellationToken,
) -> HttpResult<()> {
    if token.is_cancellation_requested() {
        return Err(HttpError::canceled());
    }
    if delay.is_zero() {
        return Ok(());
    }
    let mut rem_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX).max(1);
    while rem_ms > 0 {
        let step = rem_ms.min(u32::MAX as u64) as u32;
        Task::delay_with_token(step, token).await?;
        rem_ms = rem_ms.saturating_sub(step as u64);
    }
    Ok(())
}
