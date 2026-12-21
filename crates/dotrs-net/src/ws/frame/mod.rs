mod decode;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use dotrs_core::System::Convert;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};
use dotrs_crypto::System::Security::Cryptography::{RandomNumberGenerator, Sha1, fixed_time_eq};

use decode::parse_close_payload_parts;

const WS_ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const DEFAULT_MAX_FRAME_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTROL_PAYLOAD_BYTES: usize = 125;

/// WebSocket フレームコーデックの動作ロール（サーバー共用）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketRole {
    Client,
    Server,
}

/// RFC 6455 §5.2 オペコード
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketOpcode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl WebSocketOpcode {
    /// 生の 4 ビット値から `WebSocketOpcode` を生成します（未定義値は `None`）。
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    /// ワイヤ上の 4 ビット表現を返します。
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    /// コントロールフレーム（`Close` / `Ping` / `Pong`）かどうかを返します。
    pub const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// RFC 6455 §7.4 Close ステータスコード（.NET の `WebSocketCloseStatus` に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WebSocketCloseStatus {
    NormalClosure,
    GoingAway,
    ProtocolError,
    InvalidMessageType,
    Empty,
    InvalidPayloadData,
    PolicyViolation,
    MessageTooBig,
    MandatoryExtension,
    InternalServerError,
    Custom(u16),
}

impl WebSocketCloseStatus {
    /// 数値ステータスコードから `WebSocketCloseStatus` を構築します。
    pub const fn from_u16(code: u16) -> Self {
        match code {
            1000 => Self::NormalClosure,
            1001 => Self::GoingAway,
            1002 => Self::ProtocolError,
            1003 => Self::InvalidMessageType,
            1005 => Self::Empty,
            1007 => Self::InvalidPayloadData,
            1008 => Self::PolicyViolation,
            1009 => Self::MessageTooBig,
            1010 => Self::MandatoryExtension,
            1011 => Self::InternalServerError,
            other => Self::Custom(other),
        }
    }

    /// 数値ステータスコードを返します。
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::NormalClosure => 1000,
            Self::GoingAway => 1001,
            Self::ProtocolError => 1002,
            Self::InvalidMessageType => 1003,
            Self::Empty => 1005,
            Self::InvalidPayloadData => 1007,
            Self::PolicyViolation => 1008,
            Self::MessageTooBig => 1009,
            Self::MandatoryExtension => 1010,
            Self::InternalServerError => 1011,
            Self::Custom(code) => code,
        }
    }

    /// RFC 6455 §7.4 に基づき、ワイヤ上で送受信可能なステータスコードかを判定します。
    pub const fn is_valid_wire_code(code: u16) -> bool {
        matches!(code, 1000..=1003 | 1007..=1011 | 3000..=4999)
    }

    /// このステータスコードがワイヤ上で送受信可能かを判定します。
    pub const fn is_valid_on_wire(self) -> bool {
        Self::is_valid_wire_code(self.as_u16())
    }
}

/// WebSocket で送受信されるメッセージ単位
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebSocketMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<(WebSocketCloseStatus, String)>),
}

/// フレーム・メッセージサイズ上限設定（OOM 防止）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebSocketFrameOptions {
    /// 1 フレームあたりの最大ペイロードバイト数（既定: 4 MiB）
    pub max_frame_payload_bytes: usize,
    /// フラグメント結合後を含む 1 メッセージあたりの最大バイト数（既定: 16 MiB）
    pub max_message_bytes: usize,
}

impl Default for WebSocketFrameOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl WebSocketFrameOptions {
    /// 既定値（1 フレーム 4 MiB・1 メッセージ 16 MiB）でオプションを生成します。
    pub const fn new() -> Self {
        Self {
            max_frame_payload_bytes: DEFAULT_MAX_FRAME_PAYLOAD_BYTES,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
        }
    }

    /// 1 フレームあたりの最大ペイロードバイト数を設定します。
    pub const fn with_max_frame_payload_bytes(mut self, max_bytes: usize) -> Self {
        self.max_frame_payload_bytes = max_bytes;
        self
    }

    /// 1 メッセージあたりの最大バイト数を設定します。
    pub const fn with_max_message_bytes(mut self, max_bytes: usize) -> Self {
        self.max_message_bytes = max_bytes;
        self
    }
}

/// CSPRNG から 16 バイトのランダムな `Sec-WebSocket-Key`（Base64）を生成します。
pub fn generate_websocket_key() -> IoResult<String> {
    let raw = RandomNumberGenerator::get_array::<16>().map_err(|_| {
        IoError::new(
            IoErrorKind::Other,
            "WebSocket ハンドシェイク鍵の乱数生成に失敗しました",
        )
    })?;
    Ok(Convert::to_base64_string(&raw))
}

/// RFC 6455 §1.3 / §4.2.2 に従い `Sec-WebSocket-Accept` の期待値を算出します。
pub fn compute_websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(WS_ACCEPT_GUID);
    let digest = hasher.finalize();
    Convert::to_base64_string(&digest)
}

/// サーバーが返した `Sec-WebSocket-Accept` を定数時間比較で検証します。
pub fn verify_websocket_accept(key: &str, accept_header: &str) -> bool {
    let expected = compute_websocket_accept(key);
    fixed_time_eq(expected.as_bytes(), accept_header.trim().as_bytes())
}

/// RFC 6455 §5.3 の 4 バイト XOR マスクを直接添字ゼロでインプレース適用／解除します。
pub fn apply_mask(payload: &mut [u8], mask_key: [u8; 4]) {
    let key_word = u32::from_ne_bytes(mask_key);
    if key_word == 0 {
        return;
    }

    let mut chunks = payload.chunks_exact_mut(4);
    for chunk in &mut chunks {
        if let Ok(arr) = <[u8; 4]>::try_from(&*chunk) {
            let masked = (u32::from_ne_bytes(arr) ^ key_word).to_ne_bytes();
            chunk.copy_from_slice(&masked);
        }
    }
    for (byte, &mask) in chunks.into_remainder().iter_mut().zip(mask_key.iter()) {
        *byte ^= mask;
    }
}

/// RFC 6455 双方向フレームエンコーダ／デコーダ（100% Sans-I/O・クライアント／サーバー共用）
pub struct WebSocketCodec {
    role: WebSocketRole,
    options: WebSocketFrameOptions,
    read_buf: Vec<u8>,
    read_pos: usize,
    frag_opcode: Option<WebSocketOpcode>,
    frag_buf: Vec<u8>,
}

impl fmt::Debug for WebSocketCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketCodec")
            .field("role", &self.role)
            .field("options", &self.options)
            .field("buffered_len", &self.buffered_len())
            .field("fragmenting", &self.frag_opcode.is_some())
            .finish()
    }
}

impl WebSocketCodec {
    /// 既定のフレームサイズ制限で新しい `WebSocketCodec` を生成します。
    pub const fn new(role: WebSocketRole) -> Self {
        Self::with_options(role, WebSocketFrameOptions::new())
    }

    /// 指定したサイズ上限オプションで新しい `WebSocketCodec` を生成します。
    pub const fn with_options(role: WebSocketRole, options: WebSocketFrameOptions) -> Self {
        Self {
            role,
            options,
            read_buf: Vec::new(),
            read_pos: 0,
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    /// HTTP Upgrade 先読み残余バイト列を引き継いで新しい `WebSocketCodec` を生成します。
    pub fn with_initial_buffer(
        role: WebSocketRole,
        options: WebSocketFrameOptions,
        initial_bytes: Vec<u8>,
    ) -> Self {
        Self {
            role,
            options,
            read_buf: initial_bytes,
            read_pos: 0,
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    /// 動作ロールを返します。
    pub const fn role(&self) -> WebSocketRole {
        self.role
    }

    /// フレームサイズ上限設定を返します。
    pub const fn options(&self) -> WebSocketFrameOptions {
        self.options
    }

    /// 未解析のまま内部バッファに残っているバイト数を返します。
    pub fn buffered_len(&self) -> usize {
        self.read_buf.len().saturating_sub(self.read_pos)
    }

    /// 任意の `fin` / `opcode` / `payload` から RFC 6455 フレームを `out` へ書き出します。
    pub fn encode_frame(
        &self,
        fin: bool,
        opcode: WebSocketOpcode,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> IoResult<()> {
        if opcode.is_control() {
            if !fin {
                return Err(invalid_input(
                    "コントロールフレームを分割して送信することはできません",
                ));
            }
            if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
                return Err(invalid_input(
                    "コントロールフレームのペイロードは 125 バイト以下である必要があります",
                ));
            }
        }
        if opcode == WebSocketOpcode::Close {
            parse_close_payload_parts(
                payload,
                IoErrorKind::InvalidInput,
                IoErrorKind::InvalidInput,
            )?;
        }

        let len_u64 = u64::try_from(payload.len())
            .map_err(|_| invalid_input("ペイロード長が 64 ビット符号なし整数を超えています"))?;
        if (len_u64 >> 63) != 0 {
            return Err(invalid_input(
                "ペイロード長が RFC 6455 の 63 ビット上限を超えています",
            ));
        }

        let mask_key = match self.role {
            WebSocketRole::Client => {
                Some(RandomNumberGenerator::get_array::<4>().map_err(|_| {
                    IoError::new(
                        IoErrorKind::Other,
                        "WebSocket マスク鍵の乱数生成に失敗しました",
                    )
                })?)
            }
            WebSocketRole::Server => None,
        };

        let (ext_len, len7) = if payload.len() <= 125 {
            (0usize, payload.len() as u8)
        } else if payload.len() <= 65_535 {
            (2usize, 126u8)
        } else {
            (8usize, 127u8)
        };
        let header_len = 2usize + ext_len + if mask_key.is_some() { 4usize } else { 0usize };
        let total_len = header_len
            .checked_add(payload.len())
            .ok_or_else(|| invalid_input("WebSocket フレーム出力長が桁あふれしました"))?;
        reserve_vec(
            out,
            total_len,
            "WebSocket フレーム出力バッファの確保に失敗しました",
        )?;

        let b0 = (if fin { 0x80u8 } else { 0x00u8 }) | opcode.as_u8();
        let b1 = (if mask_key.is_some() { 0x80u8 } else { 0x00u8 }) | len7;
        out.push(b0);
        out.push(b1);
        if len7 == 126 {
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else if len7 == 127 {
            out.extend_from_slice(&len_u64.to_be_bytes());
        }
        if let Some(key) = mask_key {
            out.extend_from_slice(&key);
        }

        let payload_start = out.len();
        out.extend_from_slice(payload);
        if let Some(key) = mask_key
            && let Some(written) = out.get_mut(payload_start..)
        {
            apply_mask(written, key);
        }
        Ok(())
    }

    /// 単一テキストフレームを `out` へエンコードします。
    pub fn encode_text(&self, text: &str, out: &mut Vec<u8>) -> IoResult<()> {
        self.encode_frame(true, WebSocketOpcode::Text, text.as_bytes(), out)
    }

    /// 単一バイナリフレームを `out` へエンコードします。
    pub fn encode_binary(&self, data: &[u8], out: &mut Vec<u8>) -> IoResult<()> {
        self.encode_frame(true, WebSocketOpcode::Binary, data, out)
    }

    /// `Ping` フレームを `out` へエンコードします（125 バイト超は `InvalidInput`）。
    pub fn encode_ping(&self, payload: &[u8], out: &mut Vec<u8>) -> IoResult<()> {
        self.encode_frame(true, WebSocketOpcode::Ping, payload, out)
    }

    /// `Pong` フレームを `out` へエンコードします（125 バイト超は `InvalidInput`）。
    pub fn encode_pong(&self, payload: &[u8], out: &mut Vec<u8>) -> IoResult<()> {
        self.encode_frame(true, WebSocketOpcode::Pong, payload, out)
    }

    /// `Close` フレームを `out` へエンコードします（無効コードや 125 バイト超は `InvalidInput`）。
    pub fn encode_close(
        &self,
        status: Option<(WebSocketCloseStatus, &str)>,
        out: &mut Vec<u8>,
    ) -> IoResult<()> {
        let Some((code_status, reason)) = status else {
            return self.encode_frame(true, WebSocketOpcode::Close, &[], out);
        };
        let code = code_status.as_u16();
        if !WebSocketCloseStatus::is_valid_wire_code(code) {
            return Err(invalid_input(
                "ワイヤ上で送出できない Close ステータスコードが指定されました",
            ));
        }
        let reason_bytes = reason.as_bytes();
        let total_len = 2usize
            .checked_add(reason_bytes.len())
            .ok_or_else(|| invalid_input("Close フレームの理由文字列長が桁あふれしました"))?;
        if total_len > MAX_CONTROL_PAYLOAD_BYTES {
            return Err(invalid_input(
                "Close フレームのペイロード（コード + 理由）は 125 バイト以下である必要があります",
            ));
        }

        let mut buf = [0u8; MAX_CONTROL_PAYLOAD_BYTES];
        if let Some(code_dst) = buf.get_mut(..2) {
            code_dst.copy_from_slice(&code.to_be_bytes());
        }
        if let Some(reason_dst) = buf.get_mut(2..total_len) {
            reason_dst.copy_from_slice(reason_bytes);
        }
        let payload = buf.get(..total_len).unwrap_or(&[]);
        self.encode_frame(true, WebSocketOpcode::Close, payload, out)
    }
}

fn reserve_vec(buf: &mut Vec<u8>, extra: usize, msg: &'static str) -> IoResult<()> {
    buf.try_reserve(extra)
        .map_err(|_| IoError::new(IoErrorKind::Other, msg))
}

const fn invalid_input(msg: &'static str) -> IoError {
    IoError::new(IoErrorKind::InvalidInput, msg)
}
