use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use dotrs_async::CancellationToken;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult, Read, Write};

use crate::http::client::HttpProxy;
use crate::http::{HttpError, HttpHeaders, HttpResult};
#[cfg(feature = "tls")]
use crate::tls::TlsClientConfig;

use super::handshake::{
    EstablishedWs, WsProxySelection, establish_sync, establish_with_token_async,
    is_reserved_ws_header, validate_subprotocol_token,
};
use super::transport::{WsTransport, canceled_io_error, map_io_cancel};
use super::{
    WebSocketCloseStatus, WebSocketCodec, WebSocketFrameOptions, WebSocketMessage, WebSocketRole,
};

const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 30;
const READ_CHUNK_BYTES: usize = 4096;

/// WebSocket 接続状態（.NET の `System.Net.WebSockets.WebSocketState` に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketState {
    Connecting,
    Open,
    CloseSent,
    CloseReceived,
    Closed,
    Aborted,
}

/// `ClientWebSocket` の接続・フレーム・TLS・プロキシ設定オプション
#[derive(Clone, Debug)]
pub struct ClientWebSocketOptions {
    pub(super) subprotocols: Vec<String>,
    pub(super) headers: HttpHeaders,
    pub(super) connect_timeout: Option<Duration>,
    pub(super) frame_options: WebSocketFrameOptions,
    pub(super) auto_pong: bool,
    pub(super) proxy: Option<HttpProxy>,
    pub(super) proxy_selection: WsProxySelection,
    #[cfg(feature = "tls")]
    pub(super) tls_config: TlsClientConfig,
}

impl Default for ClientWebSocketOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientWebSocketOptions {
    /// 既定値で新しい `ClientWebSocketOptions` を生成します。
    pub fn new() -> Self {
        Self {
            subprotocols: Vec::new(),
            headers: HttpHeaders::new(),
            connect_timeout: Some(Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS)),
            frame_options: WebSocketFrameOptions::new(),
            auto_pong: true,
            proxy: None,
            proxy_selection: WsProxySelection::Disabled,
            #[cfg(feature = "tls")]
            tls_config: TlsClientConfig::new(),
        }
    }

    /// 交渉するサブプロトコル（`Sec-WebSocket-Protocol`）を追加します。
    pub fn add_subprotocol(&mut self, protocol: &str) -> HttpResult<&mut Self> {
        validate_subprotocol_token(protocol)?;
        if !self.subprotocols.iter().any(|p| p == protocol) {
            self.subprotocols.push(String::from(protocol));
        }
        Ok(self)
    }

    /// 交渉するサブプロトコルを追加して自身を返します（ビルダー形式）。
    pub fn with_subprotocol(mut self, protocol: &str) -> HttpResult<Self> {
        self.add_subprotocol(protocol)?;
        Ok(self)
    }

    /// ハンドシェイク時に送信するカスタム HTTP ヘッダーを設定します（予約ヘッダーの上書きは拒否）。
    pub fn set_header(&mut self, name: &str, value: &str) -> HttpResult<&mut Self> {
        if is_reserved_ws_header(name) {
            return Err(HttpError::InvalidHeader(
                "WebSocket 予約ヘッダーは手動で上書きできません",
            ));
        }
        self.headers.set(name, value)?;
        Ok(self)
    }

    /// ハンドシェイク時に送信するカスタム HTTP ヘッダーを設定して自身を返します。
    pub fn with_header(mut self, name: &str, value: &str) -> HttpResult<Self> {
        self.set_header(name, value)?;
        Ok(self)
    }

    /// TCP / ハンドシェイクの接続タイムアウトを設定します。
    pub const fn with_connect_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// WebSocket フレーム／メッセージの最大サイズ制限を設定します。
    pub const fn with_frame_options(mut self, options: WebSocketFrameOptions) -> Self {
        self.frame_options = options;
        self
    }

    /// `Ping` フレーム受信時の自動 `Pong` 応答の有効／無効を設定します（既定: `true`）。
    pub const fn with_auto_pong(mut self, enabled: bool) -> Self {
        self.auto_pong = enabled;
        self
    }

    /// 使用する HTTP `CONNECT` プロキシを明示設定します。
    pub fn with_proxy(mut self, proxy: HttpProxy) -> Self {
        self.proxy = Some(proxy);
        self.proxy_selection = WsProxySelection::Explicit;
        self
    }

    /// 環境変数（`HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` 等）からのプロキシ解決を有効化します。
    pub const fn with_proxy_from_env(mut self, enabled: bool) -> Self {
        self.proxy_selection = if enabled {
            WsProxySelection::FromEnv
        } else {
            WsProxySelection::Disabled
        };
        self
    }

    /// `wss://` 接続で使用する TLS クライアント設定を指定します。
    #[cfg(feature = "tls")]
    pub fn with_tls_config(mut self, config: TlsClientConfig) -> Self {
        self.tls_config = config;
        self
    }

    /// `wss://` 接続で自己署名証明書などの未信頼証明書を許可するか設定します（テスト・開発用）。
    #[cfg(feature = "tls")]
    pub fn danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.tls_config = self.tls_config.danger_accept_invalid_certs(accept);
        self
    }
}

enum DecodeStep {
    Message(WebSocketMessage),
    Continue,
    NeedMoreData,
}

/// RFC 6455 準拠の同期・非同期 WebSocket クライアント（.NET の `ClientWebSocket` に相当）
pub struct ClientWebSocket {
    transport: WsTransport,
    codec: WebSocketCodec,
    state: WebSocketState,
    subprotocol: Option<String>,
    response_headers: HttpHeaders,
    close_status: Option<WebSocketCloseStatus>,
    close_description: Option<String>,
    auto_pong: bool,
}

impl fmt::Debug for ClientWebSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientWebSocket")
            .field("state", &self.state)
            .field("subprotocol", &self.subprotocol)
            .field("close_status", &self.close_status)
            .field("auto_pong", &self.auto_pong)
            .finish()
    }
}

impl ClientWebSocket {
    fn from_established(established: EstablishedWs, options: &ClientWebSocketOptions) -> Self {
        Self {
            transport: established.transport,
            codec: WebSocketCodec::with_initial_buffer(
                WebSocketRole::Client,
                options.frame_options,
                established.initial_read_buf,
            ),
            state: WebSocketState::Open,
            subprotocol: established.subprotocol,
            response_headers: established.response_headers,
            close_status: None,
            close_description: None,
            auto_pong: options.auto_pong,
        }
    }

    /// 既定オプションで `ws://` または `wss://` へ同期接続します。
    pub fn connect(uri: &str) -> HttpResult<Self> {
        Self::connect_with_options(uri, &ClientWebSocketOptions::new())
    }

    /// オプション指定付きで `ws://` または `wss://` へ同期接続します。
    pub fn connect_with_options(uri: &str, options: &ClientWebSocketOptions) -> HttpResult<Self> {
        let established = establish_sync(uri, options)?;
        Ok(Self::from_established(established, options))
    }

    /// 既定オプションで `ws://` または `wss://` へ非同期接続します。
    pub async fn connect_async(uri: &str) -> HttpResult<Self> {
        Self::connect_with_options_async(uri, &ClientWebSocketOptions::new()).await
    }

    /// オプション指定付きで `ws://` または `wss://` へ非同期接続します。
    pub async fn connect_with_options_async(
        uri: &str,
        options: &ClientWebSocketOptions,
    ) -> HttpResult<Self> {
        Self::connect_with_token_async(uri, options, &CancellationToken::none()).await
    }

    /// キャンセルトークン監視付きで `ws://` または `wss://` へ非同期接続します。
    pub async fn connect_with_token_async(
        uri: &str,
        options: &ClientWebSocketOptions,
        token: &CancellationToken,
    ) -> HttpResult<Self> {
        let established = establish_with_token_async(uri, options, token).await?;
        Ok(Self::from_established(established, options))
    }

    /// 現在の WebSocket 接続状態を返します。
    pub const fn state(&self) -> WebSocketState {
        self.state
    }

    /// サーバーと合意したサブプロトコルを返します（未指定／未合意時は `None`）。
    pub fn subprotocol(&self) -> Option<&str> {
        self.subprotocol.as_deref()
    }

    /// 受信した Close フレームのステータスコードを返します。
    pub const fn close_status(&self) -> Option<WebSocketCloseStatus> {
        self.close_status
    }

    /// 受信した Close フレームの理由文字列を返します。
    pub fn close_status_description(&self) -> Option<&str> {
        self.close_description.as_deref()
    }

    /// HTTP `101 Switching Protocols` 応答に含まれていたヘッダー一覧を返します。
    pub const fn response_headers(&self) -> &HttpHeaders {
        &self.response_headers
    }

    /// UTF-8 テキストメッセージを同期送信します。
    pub fn send_text(&mut self, text: &str) -> IoResult<()> {
        self.send_encoded_sync(|codec, out| codec.encode_text(text, out))
    }

    /// UTF-8 テキストメッセージを非同期送信します。
    pub async fn send_text_async(&mut self, text: &str) -> IoResult<()> {
        self.send_text_with_token_async(text, &CancellationToken::none())
            .await
    }

    /// キャンセルトークン監視付きで UTF-8 テキストメッセージを非同期送信します。
    pub async fn send_text_with_token_async(
        &mut self,
        text: &str,
        token: &CancellationToken,
    ) -> IoResult<()> {
        self.send_encoded_with_token_async(token, |codec, out| codec.encode_text(text, out))
            .await
    }

    /// バイナリメッセージを同期送信します。
    pub fn send_binary(&mut self, data: &[u8]) -> IoResult<()> {
        self.send_encoded_sync(|codec, out| codec.encode_binary(data, out))
    }

    /// バイナリメッセージを非同期送信します。
    pub async fn send_binary_async(&mut self, data: &[u8]) -> IoResult<()> {
        self.send_binary_with_token_async(data, &CancellationToken::none())
            .await
    }

    /// キャンセルトークン監視付きでバイナリメッセージを非同期送信します。
    pub async fn send_binary_with_token_async(
        &mut self,
        data: &[u8],
        token: &CancellationToken,
    ) -> IoResult<()> {
        self.send_encoded_with_token_async(token, |codec, out| codec.encode_binary(data, out))
            .await
    }

    /// `Ping` コントロールフレームを同期送信します（125 バイト超はエラー）。
    pub fn send_ping(&mut self, payload: &[u8]) -> IoResult<()> {
        self.send_encoded_sync(|codec, out| codec.encode_ping(payload, out))
    }

    /// `Ping` コントロールフレームを非同期送信します（125 バイト超はエラー）。
    pub async fn send_ping_async(&mut self, payload: &[u8]) -> IoResult<()> {
        self.send_encoded_with_token_async(&CancellationToken::none(), |codec, out| {
            codec.encode_ping(payload, out)
        })
        .await
    }

    /// `Pong` コントロールフレームを同期送信します（125 バイト超はエラー）。
    pub fn send_pong(&mut self, payload: &[u8]) -> IoResult<()> {
        self.send_encoded_sync(|codec, out| codec.encode_pong(payload, out))
    }

    /// `Pong` コントロールフレームを非同期送信します（125 バイト超はエラー）。
    pub async fn send_pong_async(&mut self, payload: &[u8]) -> IoResult<()> {
        self.send_encoded_with_token_async(&CancellationToken::none(), |codec, out| {
            codec.encode_pong(payload, out)
        })
        .await
    }

    /// 次のメッセージを同期受信します（`auto_pong` 有効時は `Ping` へ自動応答して継続）。
    pub fn receive(&mut self) -> IoResult<WebSocketMessage> {
        self.ensure_can_receive()?;
        let mut buf = [0u8; READ_CHUNK_BYTES];
        loop {
            match self.decode_step_sync()? {
                DecodeStep::Message(msg) => return Ok(msg),
                DecodeStep::Continue => continue,
                DecodeStep::NeedMoreData => self.read_into_codec_sync(&mut buf, false)?,
            }
        }
    }

    /// 次のメッセージを非同期受信します（`auto_pong` 有効時は `Ping` へ自動応答して継続）。
    pub async fn receive_async(&mut self) -> IoResult<WebSocketMessage> {
        self.receive_with_token_async(&CancellationToken::none())
            .await
    }

    /// キャンセルトークン監視付きで次のメッセージを非同期受信します。
    pub async fn receive_with_token_async(
        &mut self,
        token: &CancellationToken,
    ) -> IoResult<WebSocketMessage> {
        if token.is_cancellation_requested() {
            self.state = WebSocketState::Aborted;
            return Err(canceled_io_error());
        }
        self.ensure_can_receive()?;
        let mut buf = [0u8; READ_CHUNK_BYTES];
        loop {
            match self.decode_step_with_token_async(token).await? {
                DecodeStep::Message(msg) => return Ok(msg),
                DecodeStep::Continue => continue,
                DecodeStep::NeedMoreData => {
                    self.read_into_codec_with_token_async(&mut buf, token, false)
                        .await?;
                }
            }
        }
    }

    /// 双方向 Close ハンドシェイクを同期完了します。
    pub fn close(&mut self, status: WebSocketCloseStatus, description: &str) -> IoResult<()> {
        match self.state {
            WebSocketState::Closed => return Ok(()),
            WebSocketState::Open | WebSocketState::CloseReceived => {
                self.close_output(status, description)?;
            }
            WebSocketState::CloseSent => {}
            WebSocketState::Connecting | WebSocketState::Aborted => {
                return Err(not_connected_error(
                    "閉じられたまたは未接続の WebSocket はクローズできません",
                ));
            }
        }
        if self.state == WebSocketState::Closed {
            return Ok(());
        }
        self.drain_until_closed_sync()
    }

    /// 双方向 Close ハンドシェイクを非同期完了します。
    pub async fn close_async(
        &mut self,
        status: WebSocketCloseStatus,
        description: &str,
    ) -> IoResult<()> {
        self.close_with_token_async(status, description, &CancellationToken::none())
            .await
    }

    /// キャンセルトークン監視付きで双方向 Close ハンドシェイクを非同期完了します。
    pub async fn close_with_token_async(
        &mut self,
        status: WebSocketCloseStatus,
        description: &str,
        token: &CancellationToken,
    ) -> IoResult<()> {
        if token.is_cancellation_requested() {
            self.state = WebSocketState::Aborted;
            return Err(canceled_io_error());
        }
        match self.state {
            WebSocketState::Closed => return Ok(()),
            WebSocketState::Open | WebSocketState::CloseReceived => {
                let wire = self.encode_close_wire(status, description)?;
                self.write_wire_with_token_async(&wire, token).await?;
                if self.state == WebSocketState::CloseReceived {
                    self.state = WebSocketState::Closed;
                    self.transport.shutdown_tls_best_effort_async().await;
                    return Ok(());
                }
                self.state = WebSocketState::CloseSent;
            }
            WebSocketState::CloseSent => {}
            WebSocketState::Connecting | WebSocketState::Aborted => {
                return Err(not_connected_error(
                    "閉じられたまたは未接続の WebSocket はクローズできません",
                ));
            }
        }
        self.drain_until_closed_with_token_async(token).await
    }

    /// 送信側の Close フレームのみを同期送出し、残余メッセージの受信を継続可能にします。
    pub fn close_output(
        &mut self,
        status: WebSocketCloseStatus,
        description: &str,
    ) -> IoResult<()> {
        self.ensure_can_send()?;
        let wire = self.encode_close_wire(status, description)?;
        self.write_wire_sync(&wire)?;
        if self.state == WebSocketState::CloseReceived {
            self.state = WebSocketState::Closed;
            self.transport.shutdown_tls_best_effort();
        } else {
            self.state = WebSocketState::CloseSent;
        }
        Ok(())
    }

    /// 送信側の Close フレームのみを非同期送出し、残余メッセージの受信を継続可能にします。
    pub async fn close_output_async(
        &mut self,
        status: WebSocketCloseStatus,
        description: &str,
    ) -> IoResult<()> {
        self.ensure_can_send()?;
        let wire = self.encode_close_wire(status, description)?;
        self.write_wire_with_token_async(&wire, &CancellationToken::none())
            .await?;
        if self.state == WebSocketState::CloseReceived {
            self.state = WebSocketState::Closed;
            self.transport.shutdown_tls_best_effort_async().await;
        } else {
            self.state = WebSocketState::CloseSent;
        }
        Ok(())
    }

    fn ensure_can_send(&self) -> IoResult<()> {
        if matches!(
            self.state,
            WebSocketState::Open | WebSocketState::CloseReceived
        ) {
            Ok(())
        } else {
            Err(not_connected_error(
                "現在の WebSocket 状態ではフレームを送信できません",
            ))
        }
    }

    fn ensure_can_receive(&self) -> IoResult<()> {
        if matches!(self.state, WebSocketState::Open | WebSocketState::CloseSent) {
            Ok(())
        } else {
            Err(not_connected_error(
                "現在の WebSocket 状態ではメッセージを受信できません",
            ))
        }
    }

    fn send_encoded_sync<F>(&mut self, encode: F) -> IoResult<()>
    where
        F: FnOnce(&WebSocketCodec, &mut Vec<u8>) -> IoResult<()>,
    {
        self.ensure_can_send()?;
        let mut wire = Vec::new();
        encode(&self.codec, &mut wire)?;
        self.write_wire_sync(&wire)
    }

    async fn send_encoded_with_token_async<F>(
        &mut self,
        token: &CancellationToken,
        encode: F,
    ) -> IoResult<()>
    where
        F: FnOnce(&WebSocketCodec, &mut Vec<u8>) -> IoResult<()>,
    {
        if token.is_cancellation_requested() {
            self.state = WebSocketState::Aborted;
            return Err(canceled_io_error());
        }
        self.ensure_can_send()?;
        let mut wire = Vec::new();
        encode(&self.codec, &mut wire)?;
        self.write_wire_with_token_async(&wire, token).await
    }

    fn encode_close_wire(
        &self,
        status: WebSocketCloseStatus,
        description: &str,
    ) -> IoResult<Vec<u8>> {
        let mut wire = Vec::new();
        if status == WebSocketCloseStatus::Empty && description.is_empty() {
            self.codec.encode_close(None, &mut wire)?;
        } else {
            self.codec
                .encode_close(Some((status, description)), &mut wire)?;
        }
        Ok(wire)
    }

    fn write_wire_sync(&mut self, wire: &[u8]) -> IoResult<()> {
        if let Err(err) = self
            .transport
            .write_all(wire)
            .and_then(|()| self.transport.flush())
        {
            self.state = WebSocketState::Aborted;
            return Err(err);
        }
        Ok(())
    }

    async fn write_wire_with_token_async(
        &mut self,
        wire: &[u8],
        token: &CancellationToken,
    ) -> IoResult<()> {
        if let Err(err) = self.transport.write_all_with_token_async(wire, token).await {
            self.state = WebSocketState::Aborted;
            return Err(map_io_cancel(err, token));
        }
        Ok(())
    }

    fn record_close_info(&mut self, info: &Option<(WebSocketCloseStatus, String)>) {
        match info {
            Some((st, desc)) => {
                self.close_status = Some(*st);
                self.close_description = Some(desc.clone());
            }
            None => {
                self.close_status = Some(WebSocketCloseStatus::Empty);
                self.close_description = None;
            }
        }
        self.state = match self.state {
            WebSocketState::CloseSent => WebSocketState::Closed,
            _ => WebSocketState::CloseReceived,
        };
    }

    fn read_into_codec_sync(&mut self, buf: &mut [u8], allow_clean_eof: bool) -> IoResult<()> {
        let n = match self.transport.read(buf) {
            Ok(n) => n,
            Err(err) => {
                self.state = WebSocketState::Aborted;
                return Err(err);
            }
        };
        if n == 0 {
            if allow_clean_eof && self.codec.buffered_len() == 0 {
                self.state = WebSocketState::Closed;
                self.transport.shutdown_tls_best_effort();
                return Ok(());
            }
            self.state = WebSocketState::Aborted;
            return Err(unexpected_eof_error());
        }
        let Some(received) = buf.get(..n) else {
            self.state = WebSocketState::Aborted;
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "WebSocket 受信サイズがバッファ長を超えました",
            ));
        };
        if let Err(err) = self.codec.push_bytes(received) {
            self.state = WebSocketState::Aborted;
            return Err(err);
        }
        Ok(())
    }

    async fn read_into_codec_with_token_async(
        &mut self,
        buf: &mut [u8],
        token: &CancellationToken,
        allow_clean_eof: bool,
    ) -> IoResult<()> {
        let n = match self.transport.read_with_token_async(buf, token).await {
            Ok(n) => n,
            Err(err) => {
                self.state = WebSocketState::Aborted;
                return Err(map_io_cancel(err, token));
            }
        };
        if n == 0 {
            if allow_clean_eof && self.codec.buffered_len() == 0 {
                self.state = WebSocketState::Closed;
                self.transport.shutdown_tls_best_effort_async().await;
                return Ok(());
            }
            self.state = WebSocketState::Aborted;
            return Err(unexpected_eof_error());
        }
        let Some(received) = buf.get(..n) else {
            self.state = WebSocketState::Aborted;
            return Err(IoError::new(
                IoErrorKind::InvalidData,
                "WebSocket 受信サイズがバッファ長を超えました",
            ));
        };
        if let Err(err) = self.codec.push_bytes(received) {
            self.state = WebSocketState::Aborted;
            return Err(err);
        }
        Ok(())
    }

    fn decode_step_sync(&mut self) -> IoResult<DecodeStep> {
        let decoded = match self.codec.try_decode_message() {
            Ok(Some(msg)) => msg,
            Ok(None) => return Ok(DecodeStep::NeedMoreData),
            Err(err) => {
                self.state = WebSocketState::Aborted;
                return Err(err);
            }
        };
        match decoded {
            WebSocketMessage::Ping(payload) if self.auto_pong => {
                if matches!(
                    self.state,
                    WebSocketState::Open | WebSocketState::CloseReceived
                ) {
                    let mut pong = Vec::new();
                    self.codec.encode_pong(&payload, &mut pong)?;
                    self.write_wire_sync(&pong)?;
                }
                Ok(DecodeStep::Continue)
            }
            WebSocketMessage::Close(info) => {
                self.record_close_info(&info);
                if self.state == WebSocketState::Closed {
                    self.transport.shutdown_tls_best_effort();
                }
                Ok(DecodeStep::Message(WebSocketMessage::Close(info)))
            }
            other => Ok(DecodeStep::Message(other)),
        }
    }

    async fn decode_step_with_token_async(
        &mut self,
        token: &CancellationToken,
    ) -> IoResult<DecodeStep> {
        let decoded = match self.codec.try_decode_message() {
            Ok(Some(msg)) => msg,
            Ok(None) => return Ok(DecodeStep::NeedMoreData),
            Err(err) => {
                self.state = WebSocketState::Aborted;
                return Err(err);
            }
        };
        match decoded {
            WebSocketMessage::Ping(payload) if self.auto_pong => {
                if matches!(
                    self.state,
                    WebSocketState::Open | WebSocketState::CloseReceived
                ) {
                    let mut pong = Vec::new();
                    self.codec.encode_pong(&payload, &mut pong)?;
                    self.write_wire_with_token_async(&pong, token).await?;
                }
                Ok(DecodeStep::Continue)
            }
            WebSocketMessage::Close(info) => {
                self.record_close_info(&info);
                if self.state == WebSocketState::Closed {
                    self.transport.shutdown_tls_best_effort_async().await;
                }
                Ok(DecodeStep::Message(WebSocketMessage::Close(info)))
            }
            other => Ok(DecodeStep::Message(other)),
        }
    }

    fn drain_until_closed_sync(&mut self) -> IoResult<()> {
        let mut buf = [0u8; READ_CHUNK_BYTES];
        while self.state != WebSocketState::Closed {
            match self.decode_step_sync()? {
                DecodeStep::Message(WebSocketMessage::Close(_)) => return Ok(()),
                DecodeStep::Message(_) | DecodeStep::Continue => continue,
                DecodeStep::NeedMoreData => self.read_into_codec_sync(&mut buf, true)?,
            }
        }
        Ok(())
    }

    async fn drain_until_closed_with_token_async(
        &mut self,
        token: &CancellationToken,
    ) -> IoResult<()> {
        let mut buf = [0u8; READ_CHUNK_BYTES];
        while self.state != WebSocketState::Closed {
            match self.decode_step_with_token_async(token).await? {
                DecodeStep::Message(WebSocketMessage::Close(_)) => return Ok(()),
                DecodeStep::Message(_) | DecodeStep::Continue => continue,
                DecodeStep::NeedMoreData => {
                    self.read_into_codec_with_token_async(&mut buf, token, true)
                        .await?;
                }
            }
        }
        Ok(())
    }
}

const fn unexpected_eof_error() -> IoError {
    IoError::new(
        IoErrorKind::UnexpectedEof,
        "WebSocket 接続が予期せず切断されました",
    )
}

const fn not_connected_error(msg: &'static str) -> IoError {
    IoError::new(IoErrorKind::NotConnected, msg)
}
