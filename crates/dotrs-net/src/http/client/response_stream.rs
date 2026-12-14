use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use dotrs_async::CancellationToken;
use dotrs_core::System::IO::{AsyncRead, IoError, IoErrorKind, IoResult, Read};

use super::builder::ClientInner;
use super::pool::{
    ActiveConnection, CancellableHttpStream, PoolKey, drain_redirect_conn_sync,
    drain_redirect_conn_with_token_async, remaining_timeout, should_retry_after_read_error,
};
use super::{HttpClient, RedirectAction};
use crate::http::decoder::{DecompressPipeline, PumpStatus};
use crate::http::http1::{
    ChunkStep, ChunkedDecoder, Http1Options, read_response_head_async,
    write_request_with_token_async,
};
use crate::http::{
    BodyFraming, HttpError, HttpHeaders, HttpMethod, HttpRequestMessage, HttpResponseHead,
    HttpResult, HttpStatusCode, HttpVersion, StreamContent,
};

pub(super) struct PoolContext {
    pub(super) client: Arc<ClientInner>,
    pub(super) key: PoolKey,
    pub(super) want_keep_alive: bool,
}

enum StreamBodyState {
    Empty,
    ContentLength { remaining: u64 },
    Chunked { decoder: ChunkedDecoder },
    UntilEof,
    Finished,
}

enum PreReadAction {
    ReturnBytes(usize),
    NeedContentLengthRead(usize),
    NeedBufferedRead(usize),
    NeedEofRead,
}

/// ヘッダ受信直後にボディを逐次読み出すストリーミング HTTP レスポンス
pub struct HttpResponseStream {
    head: HttpResponseHead,
    conn: Option<ActiveConnection>,
    pool_ctx: Option<PoolContext>,
    http1_options: Http1Options,
    body_state: StreamBodyState,
    decoded_buf: Vec<u8>,
    decoded_pos: usize,
    decompressor: Option<DecompressPipeline>,
    aborted: bool,
}

impl fmt::Debug for HttpResponseStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponseStream")
            .field("version", &self.head.version)
            .field("status_code", &self.head.status_code)
            .field("framing", &self.head.framing)
            .field("keep_alive", &self.head.keep_alive)
            .field("aborted", &self.aborted)
            .finish()
    }
}

impl HttpResponseStream {
    pub(super) fn from_connection(
        head: HttpResponseHead,
        conn: ActiveConnection,
        pool_ctx: PoolContext,
        http1_options: Http1Options,
        decompressor: Option<DecompressPipeline>,
    ) -> Self {
        let body_state = match head.framing {
            BodyFraming::Empty | BodyFraming::ContentLength(0) => StreamBodyState::Empty,
            BodyFraming::ContentLength(n) => StreamBodyState::ContentLength { remaining: n },
            BodyFraming::Chunked => StreamBodyState::Chunked {
                decoder: ChunkedDecoder::new(false),
            },
            BodyFraming::UntilEof => StreamBodyState::UntilEof,
        };
        let mut stream = Self {
            head,
            conn: Some(conn),
            pool_ctx: Some(pool_ctx),
            http1_options,
            body_state,
            decoded_buf: Vec::new(),
            decoded_pos: 0,
            decompressor,
            aborted: false,
        };
        if matches!(stream.body_state, StreamBodyState::Empty) {
            if let Some(p) = stream.decompressor.as_mut() {
                p.mark_eof();
            }
            stream.finish_and_maybe_return_to_pool();
        }
        stream
    }

    pub const fn version(&self) -> HttpVersion {
        self.head.version
    }

    pub const fn status_code(&self) -> HttpStatusCode {
        self.head.status_code
    }

    pub fn reason_phrase(&self) -> &str {
        &self.head.reason_phrase
    }

    pub const fn headers(&self) -> &HttpHeaders {
        &self.head.headers
    }

    pub const fn framing(&self) -> BodyFraming {
        self.head.framing
    }

    pub const fn head(&self) -> &HttpResponseHead {
        &self.head
    }

    pub fn content_length(&self) -> HttpResult<Option<u64>> {
        self.head.headers.content_length()
    }

    pub const fn is_success_status_code(&self) -> bool {
        self.head.status_code.is_success()
    }

    /// ステータスコードが 200-299 以外の場合に `HttpError::StatusCode` を返します。
    pub fn ensure_success_status_code(&self) -> HttpResult<&Self> {
        if self.is_success_status_code() {
            Ok(self)
        } else {
            Err(HttpError::StatusCode {
                status: self.head.status_code,
                reason: self.head.reason_phrase.clone(),
            })
        }
    }

    fn finish_and_maybe_return_to_pool(&mut self) {
        self.body_state = StreamBodyState::Finished;
        if let (Some(conn), Some(ctx)) = (self.conn.take(), self.pool_ctx.take())
            && !self.aborted
            && ctx.want_keep_alive
            && self.head.keep_alive
            && conn.read_buf.is_empty()
        {
            ctx.client.checkin_connection(ctx.key, conn);
        }
    }

    fn abort_connection(&mut self) {
        self.aborted = true;
        self.conn = None;
        self.pool_ctx = None;
        self.decompressor = None;
        self.body_state = StreamBodyState::Finished;
    }

    fn lost_connection_err(&mut self) -> IoError {
        self.abort_connection();
        IoError::new(
            IoErrorKind::NotConnected,
            "HTTP レスポンス接続が失われました",
        )
    }

    fn take_decoded_into(&mut self, dst: &mut [u8]) -> Option<usize> {
        let avail = self.decoded_buf.get(self.decoded_pos..)?;
        if avail.is_empty() {
            return None;
        }
        let amt = dst.len().min(avail.len());
        if let (Some(out_slice), Some(src_slice)) = (dst.get_mut(..amt), avail.get(..amt)) {
            out_slice.copy_from_slice(src_slice);
        }
        self.decoded_pos = self.decoded_pos.saturating_add(amt);
        if self.decoded_pos >= self.decoded_buf.len() {
            self.decoded_buf.clear();
            self.decoded_pos = 0;
        }
        Some(amt)
    }

    fn copy_from_read_buf(read_buf: &mut Vec<u8>, dst: &mut [u8], max_bytes: usize) -> usize {
        let avail = read_buf.len().min(dst.len()).min(max_bytes);
        if avail == 0 {
            return 0;
        }
        if let (Some(out_slice), Some(src_slice)) = (dst.get_mut(..avail), read_buf.get(..avail)) {
            out_slice.copy_from_slice(src_slice);
            read_buf.drain(..avail);
            avail
        } else {
            0
        }
    }

    fn finish_raw_framing(&mut self) {
        if let Some(p) = self.decompressor.as_mut() {
            self.body_state = StreamBodyState::Empty;
            p.mark_eof();
        } else {
            self.finish_and_maybe_return_to_pool();
        }
    }

    fn flush_decoded_to_decompressor(&mut self) {
        if !self.decoded_buf.is_empty()
            && let Some(p) = self.decompressor.as_mut()
        {
            p.push_input(&self.decoded_buf);
            self.decoded_buf.clear();
        }
    }

    fn prepare_read_step(&mut self, buf: &mut [u8]) -> IoResult<PreReadAction> {
        if self.aborted {
            return Err(IoError::new(
                IoErrorKind::NotConnected,
                "HTTP レスポンスストリームは中断されています",
            ));
        }
        if buf.is_empty() {
            return Ok(PreReadAction::ReturnBytes(0));
        }

        loop {
            if let Some(pipeline) = self.decompressor.as_mut() {
                if let Some(n) = pipeline.take_output_into(buf) {
                    return Ok(PreReadAction::ReturnBytes(n));
                }
                match pipeline.pump() {
                    Ok(PumpStatus::OutputReady) => {
                        if matches!(
                            self.body_state,
                            StreamBodyState::Empty | StreamBodyState::Finished
                        ) && self.conn.is_some()
                        {
                            self.finish_and_maybe_return_to_pool();
                        }
                        if let Some(p) = self.decompressor.as_mut()
                            && let Some(n) = p.take_output_into(buf)
                        {
                            return Ok(PreReadAction::ReturnBytes(n));
                        }
                        return Ok(PreReadAction::ReturnBytes(0));
                    }
                    Ok(PumpStatus::Finished) => {
                        self.decompressor = None;
                        self.finish_and_maybe_return_to_pool();
                        return Ok(PreReadAction::ReturnBytes(0));
                    }
                    Ok(PumpStatus::NeedMoreInput) => {}
                    Err(e) => {
                        self.abort_connection();
                        return Err(e.into_io_error());
                    }
                }
            } else if let Some(n) = self.take_decoded_into(buf) {
                return Ok(PreReadAction::ReturnBytes(n));
            }

            let has_decompressor = self.decompressor.is_some();
            match &mut self.body_state {
                StreamBodyState::Empty | StreamBodyState::Finished => {
                    if let Some(p) = self.decompressor.as_mut() {
                        p.mark_eof();
                        continue;
                    }
                    return Ok(PreReadAction::ReturnBytes(0));
                }
                StreamBodyState::ContentLength { remaining } => {
                    if *remaining == 0 {
                        self.finish_raw_framing();
                        if has_decompressor {
                            continue;
                        }
                        return Ok(PreReadAction::ReturnBytes(0));
                    }
                    let Some(conn) = self.conn.as_mut() else {
                        return Err(self.lost_connection_err());
                    };
                    let max_take = usize::try_from(*remaining).unwrap_or(usize::MAX);
                    if !conn.read_buf.is_empty() {
                        let moved = if let Some(p) = self.decompressor.as_mut() {
                            let take = conn.read_buf.len().min(max_take);
                            if let Some(slice) = conn.read_buf.get(..take) {
                                p.push_input(slice);
                            }
                            conn.read_buf.drain(..take);
                            take
                        } else {
                            Self::copy_from_read_buf(&mut conn.read_buf, buf, max_take)
                        };
                        *remaining = remaining.saturating_sub(moved as u64);
                        if *remaining == 0 {
                            self.finish_raw_framing();
                        }
                        if !has_decompressor {
                            return Ok(PreReadAction::ReturnBytes(moved));
                        }
                    } else if has_decompressor {
                        return Ok(PreReadAction::NeedBufferedRead(max_take.min(4096)));
                    } else {
                        return Ok(PreReadAction::NeedContentLengthRead(buf.len().min(max_take)));
                    }
                }
                StreamBodyState::Chunked { decoder } => {
                    let Some(conn) = self.conn.as_mut() else {
                        return Err(self.lost_connection_err());
                    };
                    match decoder.feed(&mut conn.read_buf, &mut self.decoded_buf, &self.http1_options)
                    {
                        Ok(ChunkStep::Finished) => {
                            self.flush_decoded_to_decompressor();
                            self.finish_raw_framing();
                        }
                        Ok(ChunkStep::Progress) => {
                            self.flush_decoded_to_decompressor();
                        }
                        Ok(ChunkStep::NeedMoreData) => {
                            return Ok(PreReadAction::NeedBufferedRead(4096));
                        }
                        Err(e) => {
                            self.abort_connection();
                            return Err(IoError::from(e));
                        }
                    }
                }
                StreamBodyState::UntilEof => {
                    let Some(conn) = self.conn.as_mut() else {
                        self.finish_raw_framing();
                        if has_decompressor {
                            continue;
                        }
                        return Ok(PreReadAction::ReturnBytes(0));
                    };
                    if !conn.read_buf.is_empty() {
                        if let Some(p) = self.decompressor.as_mut() {
                            p.push_input(&conn.read_buf);
                            conn.read_buf.clear();
                        } else {
                            let copied =
                                Self::copy_from_read_buf(&mut conn.read_buf, buf, buf.len());
                            return Ok(PreReadAction::ReturnBytes(copied));
                        }
                    } else if has_decompressor {
                        return Ok(PreReadAction::NeedBufferedRead(4096));
                    } else {
                        return Ok(PreReadAction::NeedEofRead);
                    }
                }
            }
        }
    }

    fn finish_content_length_read(&mut self, res: IoResult<usize>) -> IoResult<usize> {
        match res {
            Ok(0) => {
                self.abort_connection();
                Err(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "Content-Length 分のボディ受信完了前に接続が切断されました",
                ))
            }
            Ok(n) => {
                if let StreamBodyState::ContentLength { remaining } = &mut self.body_state {
                    *remaining = remaining.saturating_sub(n as u64);
                    if *remaining == 0 {
                        self.finish_and_maybe_return_to_pool();
                    }
                }
                Ok(n)
            }
            Err(e) => {
                self.abort_connection();
                Err(e)
            }
        }
    }

    fn finish_buffered_socket_read(&mut self, temp: &[u8], res: IoResult<usize>) -> IoResult<()> {
        match res {
            Ok(0) => match &self.body_state {
                StreamBodyState::UntilEof => {
                    self.body_state = StreamBodyState::Empty;
                    if let Some(p) = self.decompressor.as_mut() {
                        p.mark_eof();
                    }
                    Ok(())
                }
                StreamBodyState::Chunked { decoder } => {
                    let err = IoError::from(decoder.eof_error());
                    self.abort_connection();
                    Err(err)
                }
                _ => {
                    self.abort_connection();
                    Err(IoError::new(
                        IoErrorKind::UnexpectedEof,
                        "Content-Length 分のボディ受信完了前に接続が切断されました",
                    ))
                }
            },
            Ok(n) => {
                let Some(received) = temp.get(..n) else {
                    self.abort_connection();
                    return Err(IoError::new(
                        IoErrorKind::InvalidData,
                        "HTTP ボディ受信サイズがバッファ長を超えました",
                    ));
                };
                if let Some(conn) = self.conn.as_mut() {
                    conn.read_buf.extend_from_slice(received);
                }
                Ok(())
            }
            Err(e) => {
                self.abort_connection();
                Err(e)
            }
        }
    }

    fn finish_eof_socket_read(&mut self, res: IoResult<usize>) -> IoResult<usize> {
        match res {
            Ok(0) => {
                self.finish_and_maybe_return_to_pool();
                Ok(0)
            }
            Ok(n) => Ok(n),
            Err(e) => {
                self.abort_connection();
                Err(e)
            }
        }
    }

    /// `CancellationToken` で中断可能な非同期ボディ読み取りを行います。
    pub async fn read_with_token_async(
        &mut self,
        buf: &mut [u8],
        token: &CancellationToken,
    ) -> IoResult<usize> {
        if token.is_cancellation_requested() {
            self.abort_connection();
            return Err(IoError::from(HttpError::canceled()));
        }
        loop {
            match self.prepare_read_step(buf)? {
                PreReadAction::ReturnBytes(n) => return Ok(n),
                PreReadAction::NeedContentLengthRead(to_read) => {
                    let res = match (self.conn.as_mut(), buf.get_mut(..to_read)) {
                        (Some(conn), Some(target)) => {
                            conn.stream.read_with_token_async(target, token).await
                        }
                        _ => return Err(self.lost_connection_err()),
                    };
                    return self.finish_content_length_read(res);
                }
                PreReadAction::NeedBufferedRead(limit) => {
                    let mut temp = [0u8; 4096];
                    let cap = limit.clamp(1, temp.len());
                    let res = match (self.conn.as_mut(), temp.get_mut(..cap)) {
                        (Some(conn), Some(target)) => {
                            conn.stream.read_with_token_async(target, token).await
                        }
                        _ => return Err(self.lost_connection_err()),
                    };
                    self.finish_buffered_socket_read(&temp, res)?;
                }
                PreReadAction::NeedEofRead => {
                    let res = match self.conn.as_mut() {
                        Some(conn) => conn.stream.read_with_token_async(buf, token).await,
                        None => {
                            self.finish_and_maybe_return_to_pool();
                            return Ok(0);
                        }
                    };
                    return self.finish_eof_socket_read(res);
                }
            }
        }
    }
}

impl Read for HttpResponseStream {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        loop {
            match self.prepare_read_step(buf)? {
                PreReadAction::ReturnBytes(n) => return Ok(n),
                PreReadAction::NeedContentLengthRead(to_read) => {
                    let res = match (self.conn.as_mut(), buf.get_mut(..to_read)) {
                        (Some(conn), Some(target)) => conn.stream.read(target),
                        _ => return Err(self.lost_connection_err()),
                    };
                    return self.finish_content_length_read(res);
                }
                PreReadAction::NeedBufferedRead(limit) => {
                    let mut temp = [0u8; 4096];
                    let cap = limit.clamp(1, temp.len());
                    let res = match (self.conn.as_mut(), temp.get_mut(..cap)) {
                        (Some(conn), Some(target)) => conn.stream.read(target),
                        _ => return Err(self.lost_connection_err()),
                    };
                    self.finish_buffered_socket_read(&temp, res)?;
                }
                PreReadAction::NeedEofRead => {
                    let res = match self.conn.as_mut() {
                        Some(conn) => conn.stream.read(buf),
                        None => {
                            self.finish_and_maybe_return_to_pool();
                            return Ok(0);
                        }
                    };
                    return self.finish_eof_socket_read(res);
                }
            }
        }
    }
}

impl AsyncRead for HttpResponseStream {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        self.read_with_token_async(buf, &CancellationToken::none())
            .await
    }
}

impl HttpClient {
    fn build_response_stream(
        &self,
        method: HttpMethod,
        mut head: HttpResponseHead,
        conn: ActiveConnection,
        key: PoolKey,
        want_keep_alive: bool,
    ) -> HttpResult<HttpResponseStream> {
        let decompressor = self.inner.decoders.prepare_pipeline(
            self.inner.auto_decompress,
            method,
            head.status_code,
            &mut head.headers,
            self.inner.http1_options.max_response_body_bytes,
        )?;
        Ok(HttpResponseStream::from_connection(
            head,
            conn,
            PoolContext {
                client: Arc::clone(&self.inner),
                key,
                want_keep_alive,
            },
            self.inner.http1_options,
            decompressor,
        ))
    }

    /// リクエストを同期送信し、レスポンスヘッダ受信直後の `HttpResponseStream` を返します。
    pub fn send_streaming(&self, mut request: HttpRequestMessage) -> HttpResult<HttpResponseStream> {
        self.apply_default_headers(&mut request);
        let deadline = self.compute_deadline();
        let mut redirects = 0usize;

        loop {
            let (head, conn, key, want_keep_alive) =
                self.send_head_hop_sync(&request, deadline)?;
            match self.prepare_redirect_head(
                &mut request,
                head.status_code,
                &head.headers,
                &mut redirects,
            )? {
                RedirectAction::Follow => {
                    drain_redirect_conn_sync(&self.inner, &head, conn, key, want_keep_alive);
                    continue;
                }
                RedirectAction::Return => {
                    return self.build_response_stream(
                        request.method(),
                        head,
                        conn,
                        key,
                        want_keep_alive,
                    );
                }
            }
        }
    }

    /// リクエストを非同期送信し、レスポンスヘッダ受信直後の `HttpResponseStream` を返します。
    pub async fn send_streaming_async(
        &self,
        request: HttpRequestMessage,
    ) -> HttpResult<HttpResponseStream> {
        self.send_streaming_with_token_async(request, &CancellationToken::none())
            .await
    }

    /// キャンセル監視付きでリクエストを非同期送信し、`HttpResponseStream` を返します。
    pub async fn send_streaming_with_token_async(
        &self,
        mut request: HttpRequestMessage,
        token: &CancellationToken,
    ) -> HttpResult<HttpResponseStream> {
        if token.is_cancellation_requested() {
            return Err(HttpError::canceled());
        }
        self.apply_default_headers(&mut request);
        let deadline = self.compute_deadline();
        let mut redirects = 0usize;

        loop {
            let (head, conn, key, want_keep_alive) = self
                .send_head_hop_with_token_async(&request, deadline, token)
                .await?;
            match self.prepare_redirect_head(
                &mut request,
                head.status_code,
                &head.headers,
                &mut redirects,
            )? {
                RedirectAction::Follow => {
                    drain_redirect_conn_with_token_async(
                        &self.inner,
                        &head,
                        conn,
                        key,
                        want_keep_alive,
                        token,
                    )
                    .await?;
                    continue;
                }
                RedirectAction::Return => {
                    return self.build_response_stream(
                        request.method(),
                        head,
                        conn,
                        key,
                        want_keep_alive,
                    );
                }
            }
        }
    }

    /// GET を同期実行し、成功ステータス（200-299）確認後に `HttpResponseStream` を返します。
    pub fn get_stream(&self, uri: &str) -> HttpResult<HttpResponseStream> {
        let req = self.new_request(HttpMethod::Get, uri)?;
        let stream = self.send_streaming(req)?;
        stream.ensure_success_status_code()?;
        Ok(stream)
    }

    /// GET を非同期実行し、成功ステータス（200-299）確認後に `HttpResponseStream` を返します。
    pub async fn get_stream_async(&self, uri: &str) -> HttpResult<HttpResponseStream> {
        self.get_stream_with_token_async(uri, &CancellationToken::none())
            .await
    }

    /// キャンセル監視付きで GET を非同期実行し、成功ステータス確認後に `HttpResponseStream` を返します。
    pub async fn get_stream_with_token_async(
        &self,
        uri: &str,
        token: &CancellationToken,
    ) -> HttpResult<HttpResponseStream> {
        if token.is_cancellation_requested() {
            return Err(HttpError::canceled());
        }
        let req = self.new_request(HttpMethod::Get, uri)?;
        let stream = self.send_streaming_with_token_async(req, token).await?;
        stream.ensure_success_status_code()?;
        Ok(stream)
    }

    pub(super) async fn send_head_hop_with_token_async(
        &self,
        request: &HttpRequestMessage,
        deadline_micros: Option<u64>,
        token: &CancellationToken,
    ) -> HttpResult<(HttpResponseHead, ActiveConnection, PoolKey, bool)> {
        if token.is_cancellation_requested() {
            return Err(HttpError::canceled());
        }
        let key = PoolKey::from_uri(request.uri())?;
        let want_keep_alive =
            self.inner.keep_alive && request.headers().keep_alive(request.version());

        if let Some(mut pooled) = self.inner.checkout_connection(&key) {
            let rw_timeout = remaining_timeout(deadline_micros)?;
            if pooled.stream.apply_rw_timeout(rw_timeout).is_ok() {
                let mut wrapped = CancellableHttpStream {
                    stream: &mut pooled.stream,
                    token,
                };
                match write_request_with_token_async(
                    &mut wrapped,
                    request,
                    want_keep_alive,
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
                            Ok(head) => return Ok((head, pooled, key, want_keep_alive)),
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

        let mut fresh = self
            .inner
            .open_connection_with_token_async(&key, deadline_micros, token)
            .await?;
        let mut wrapped = CancellableHttpStream {
            stream: &mut fresh.stream,
            token,
        };
        write_request_with_token_async(&mut wrapped, request, want_keep_alive, token).await?;
        let head = read_response_head_async(
            &mut wrapped,
            &mut fresh.read_buf,
            request.method(),
            &self.inner.http1_options,
        )
        .await?;
        Ok((head, fresh, key, want_keep_alive))
    }
}
