use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use dotrs_core::System::Convert;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};
use dotrs_crypto::System::Security::Cryptography::{
    RandomNumberGenerator, Sha1, fixed_time_eq,
};

const WS_ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const DEFAULT_MAX_FRAME_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONTROL_PAYLOAD_BYTES: usize = 125;
const COMPACT_THRESHOLD_BYTES: usize = 4096;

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
    let raw = RandomNumberGenerator::get_array::<16>()
        .map_err(|_| IoError::new(IoErrorKind::Other, "WebSocket ハンドシェイク鍵の乱数生成に失敗しました"))?;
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
                return Err(invalid_input("コントロールフレームを分割して送信することはできません"));
            }
            if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
                return Err(invalid_input(
                    "コントロールフレームのペイロードは 125 バイト以下である必要があります",
                ));
            }
        }
        if opcode == WebSocketOpcode::Close {
            parse_close_payload_parts(payload, IoErrorKind::InvalidInput, IoErrorKind::InvalidInput)?;
        }

        let len_u64 = u64::try_from(payload.len())
            .map_err(|_| invalid_input("ペイロード長が 64 ビット符号なし整数を超えています"))?;
        if (len_u64 >> 63) != 0 {
            return Err(invalid_input("ペイロード長が RFC 6455 の 63 ビット上限を超えています"));
        }

        let mask_key = match self.role {
            WebSocketRole::Client => Some(RandomNumberGenerator::get_array::<4>().map_err(|_| {
                IoError::new(IoErrorKind::Other, "WebSocket マスク鍵の乱数生成に失敗しました")
            })?),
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
        reserve_vec(out, total_len, "WebSocket フレーム出力バッファの確保に失敗しました")?;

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
            return Err(invalid_input("ワイヤ上で送出できない Close ステータスコードが指定されました"));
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

    /// 受信したバイト列をデコード用バッファ末尾へ追加します。
    pub fn push_bytes(&mut self, data: &[u8]) -> IoResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.compact_if_needed();
        let _ = self
            .read_buf
            .len()
            .checked_add(data.len())
            .ok_or_else(|| invalid_data("WebSocket 受信バッファサイズが桁あふれしました"))?;
        reserve_vec(
            &mut self.read_buf,
            data.len(),
            "WebSocket 受信バッファのメモリ確保に失敗しました",
        )?;
        self.read_buf.extend_from_slice(data);
        Ok(())
    }

    /// 内部バッファから次の完結した `WebSocketMessage` を 1 件デコードして返します。
    pub fn try_decode_message(&mut self) -> IoResult<Option<WebSocketMessage>> {
        loop {
            let header = {
                let avail = self.read_buf.get(self.read_pos..).unwrap_or(&[]);
                match parse_frame_header(
                    avail,
                    self.role,
                    self.frag_opcode,
                    self.frag_buf.len(),
                    self.options,
                )? {
                    Some(h) => h,
                    None => {
                        self.compact_if_empty();
                        return Ok(None);
                    }
                }
            };

            if self.buffered_len() < header.total_frame_len {
                return Ok(None);
            }

            let frame_start = self.read_pos;
            let payload_start = frame_start.saturating_add(header.header_len);
            let payload_end = frame_start.saturating_add(header.total_frame_len);
            self.read_pos = payload_end;

            if let Some(key) = header.mask_key
                && let Some(payload_mut) = self.read_buf.get_mut(payload_start..payload_end)
            {
                apply_mask(payload_mut, key);
            }

            let msg = {
                let payload = self.read_buf.get(payload_start..payload_end).unwrap_or(&[]);
                dispatch_decoded_frame(
                    &mut self.frag_opcode,
                    &mut self.frag_buf,
                    header.fin,
                    header.opcode,
                    payload,
                )?
            };
            self.compact_if_empty();
            if let Some(done) = msg {
                return Ok(Some(done));
            }
        }
    }

    fn compact_if_empty(&mut self) {
        if self.read_pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        }
    }

    fn compact_if_needed(&mut self) {
        if self.read_pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        } else if self.read_pos >= COMPACT_THRESHOLD_BYTES
            && self.read_pos >= self.read_buf.len() / 2
        {
            let remaining = self.read_buf.len().saturating_sub(self.read_pos);
            self.read_buf.copy_within(self.read_pos.., 0);
            self.read_buf.truncate(remaining);
            self.read_pos = 0;
        }
    }
}

fn dispatch_decoded_frame(
    frag_opcode: &mut Option<WebSocketOpcode>,
    frag_buf: &mut Vec<u8>,
    fin: bool,
    opcode: WebSocketOpcode,
    payload: &[u8],
) -> IoResult<Option<WebSocketMessage>> {
    match opcode {
        WebSocketOpcode::Ping => Ok(Some(WebSocketMessage::Ping(payload.to_vec()))),
        WebSocketOpcode::Pong => Ok(Some(WebSocketMessage::Pong(payload.to_vec()))),
        WebSocketOpcode::Close => {
            let parts = parse_close_payload_parts(
                payload,
                IoErrorKind::InvalidData,
                IoErrorKind::InvalidUtf8,
            )?;
            Ok(Some(WebSocketMessage::Close(
                parts.map(|(st, reason)| (st, String::from(reason))),
            )))
        }
        WebSocketOpcode::Text | WebSocketOpcode::Binary => {
            if fin {
                if opcode == WebSocketOpcode::Text {
                    let text = core::str::from_utf8(payload).map_err(|_| {
                        IoError::new(
                            IoErrorKind::InvalidUtf8,
                            "WebSocket Text フレームに不正な UTF-8 バイト列が含まれています",
                        )
                    })?;
                    Ok(Some(WebSocketMessage::Text(String::from(text))))
                } else {
                    Ok(Some(WebSocketMessage::Binary(payload.to_vec())))
                }
            } else {
                frag_buf.clear();
                reserve_vec(
                    frag_buf,
                    payload.len(),
                    "WebSocket フラグメントバッファのメモリ確保に失敗しました",
                )?;
                frag_buf.extend_from_slice(payload);
                *frag_opcode = Some(opcode);
                Ok(None)
            }
        }
        WebSocketOpcode::Continuation => {
            reserve_vec(
                frag_buf,
                payload.len(),
                "WebSocket フラグメントバッファのメモリ確保に失敗しました",
            )?;
            frag_buf.extend_from_slice(payload);
            if !fin {
                return Ok(None);
            }
            let started = frag_opcode
                .take()
                .ok_or_else(|| invalid_data("WebSocket フラグメント開始オペコードが失われています"))?;
            let assembled = core::mem::take(frag_buf);
            match started {
                WebSocketOpcode::Text => {
                    let text = String::from_utf8(assembled).map_err(|_| {
                        IoError::new(
                            IoErrorKind::InvalidUtf8,
                            "結合された WebSocket Text メッセージに不正な UTF-8 が含まれています",
                        )
                    })?;
                    Ok(Some(WebSocketMessage::Text(text)))
                }
                WebSocketOpcode::Binary => Ok(Some(WebSocketMessage::Binary(assembled))),
                _ => Err(invalid_data("不正な WebSocket フラグメント種別です")),
            }
        }
    }
}

struct ParsedHeader {
    fin: bool,
    opcode: WebSocketOpcode,
    mask_key: Option<[u8; 4]>,
    header_len: usize,
    total_frame_len: usize,
}

fn parse_frame_header(
    avail: &[u8],
    role: WebSocketRole,
    frag_opcode: Option<WebSocketOpcode>,
    frag_len: usize,
    options: WebSocketFrameOptions,
) -> IoResult<Option<ParsedHeader>> {
    let (Some(&b0), Some(&b1)) = (avail.first(), avail.get(1)) else {
        return Ok(None);
    };
    if (b0 & 0x70) != 0 {
        return Err(invalid_data("予約ビット (RSV1/RSV2/RSV3) が 0 ではありません"));
    }
    let opcode = WebSocketOpcode::from_u8(b0 & 0x0F)
        .ok_or_else(|| invalid_data("未定義の WebSocket オペコードを受信しました"))?;

    let fin = (b0 & 0x80) != 0;
    let masked = (b1 & 0x80) != 0;
    match (role, masked) {
        (WebSocketRole::Server, false) => {
            return Err(invalid_data("クライアントからの WebSocket フレームにマスクがありません"));
        }
        (WebSocketRole::Client, true) => {
            return Err(invalid_data("サーバーからの WebSocket フレームにマスクが付与されています"));
        }
        _ => {}
    }

    let len7 = b1 & 0x7F;
    if opcode.is_control() {
        if !fin {
            return Err(invalid_data("分割された WebSocket コントロールフレームを受信しました"));
        }
        if len7 > 125 {
            return Err(invalid_data(
                "WebSocket コントロールフレームのペイロード長が 125 バイトを超えています",
            ));
        }
        if opcode == WebSocketOpcode::Close && len7 == 1 {
            return Err(invalid_data("Close フレームのペイロード長に 1 バイトは指定できません"));
        }
    } else if opcode == WebSocketOpcode::Continuation {
        if frag_opcode.is_none() {
            return Err(invalid_data(
                "開始フレームが存在しない孤立した Continuation フレームを受信しました",
            ));
        }
    } else if frag_opcode.is_some() {
        return Err(invalid_data(
            "フラグメント受信の途中で新規のデータフレームを受信しました",
        ));
    }

    let (payload_len, ext_len_bytes) = match len7 {
        0..=125 => (len7 as usize, 0usize),
        126 => {
            let Some(ext) = avail.get(2..4) else {
                return Ok(None);
            };
            let arr = <[u8; 2]>::try_from(ext)
                .map_err(|_| invalid_data("16 ビット拡張ペイロード長の解析に失敗しました"))?;
            let val = u16::from_be_bytes(arr);
            if val < 126 {
                return Err(invalid_data("16 ビット拡張ペイロード長が最小エンコードではありません"));
            }
            (val as usize, 2usize)
        }
        127 => {
            let Some(ext) = avail.get(2..10) else {
                return Ok(None);
            };
            let arr = <[u8; 8]>::try_from(ext)
                .map_err(|_| invalid_data("64 ビット拡張ペイロード長の解析に失敗しました"))?;
            let val = u64::from_be_bytes(arr);
            if (val >> 63) != 0 {
                return Err(invalid_data("64 ビット拡張ペイロード長の最上位ビットが 1 です"));
            }
            if val <= 65_535 {
                return Err(invalid_data("64 ビット拡張ペイロード長が最小エンコードではありません"));
            }
            let len_usize = usize::try_from(val).map_err(|_| {
                invalid_data("ペイロード長がプラットフォームのアドレス空間上限を超えています")
            })?;
            (len_usize, 8usize)
        }
        _ => return Err(invalid_data("不正な 7 ビットペイロード長です")),
    };

    if payload_len > options.max_frame_payload_bytes {
        return Err(invalid_data(
            "WebSocket フレーム長が max_frame_payload_bytes を超過しています",
        ));
    }
    if !opcode.is_control() {
        let total_msg_len = if opcode == WebSocketOpcode::Continuation {
            frag_len
                .checked_add(payload_len)
                .ok_or_else(|| invalid_data("WebSocket メッセージの結合長が桁あふれしています"))?
        } else {
            payload_len
        };
        if total_msg_len > options.max_message_bytes {
            return Err(invalid_data(
                "WebSocket メッセージ長が max_message_bytes を超過しています",
            ));
        }
    }

    let header_len = 2usize + ext_len_bytes + if masked { 4usize } else { 0usize };
    let total_frame_len = header_len
        .checked_add(payload_len)
        .ok_or_else(|| invalid_data("WebSocket フレーム総長が桁あふれしています"))?;

    let mask_key = if masked {
        let mask_start = 2usize + ext_len_bytes;
        let Some(slice) = avail.get(mask_start..mask_start + 4usize) else {
            return Ok(None);
        };
        let arr = <[u8; 4]>::try_from(slice)
            .map_err(|_| invalid_data("WebSocket マスク鍵の読み取りに失敗しました"))?;
        Some(arr)
    } else {
        None
    };

    Ok(Some(ParsedHeader {
        fin,
        opcode,
        mask_key,
        header_len,
        total_frame_len,
    }))
}

fn parse_close_payload_parts(
    payload: &[u8],
    len_kind: IoErrorKind,
    utf8_kind: IoErrorKind,
) -> IoResult<Option<(WebSocketCloseStatus, &str)>> {
    if payload.is_empty() {
        return Ok(None);
    }
    if payload.len() == 1 {
        return Err(IoError::new(
            len_kind,
            "Close フレームのペイロード長に 1 バイトは指定できません",
        ));
    }
    let Some(code_bytes) = payload.get(..2) else {
        return Err(IoError::new(len_kind, "Close ステータスコードの読み取りに失敗しました"));
    };
    let arr = <[u8; 2]>::try_from(code_bytes)
        .map_err(|_| IoError::new(len_kind, "Close ステータスコードの形式が不正です"))?;
    let code = u16::from_be_bytes(arr);
    if !WebSocketCloseStatus::is_valid_wire_code(code) {
        return Err(IoError::new(
            len_kind,
            "ワイヤ上で無効な Close ステータスコードが指定されました",
        ));
    }
    let reason_bytes = payload.get(2..).unwrap_or(&[]);
    let reason = core::str::from_utf8(reason_bytes).map_err(|_| {
        IoError::new(utf8_kind, "Close フレームの理由文字列が有効な UTF-8 ではありません")
    })?;
    Ok(Some((WebSocketCloseStatus::from_u16(code), reason)))
}

fn reserve_vec(buf: &mut Vec<u8>, extra: usize, msg: &'static str) -> IoResult<()> {
    buf.try_reserve(extra)
        .map_err(|_| IoError::new(IoErrorKind::Other, msg))
}

const fn invalid_data(msg: &'static str) -> IoError {
    IoError::new(IoErrorKind::InvalidData, msg)
}

const fn invalid_input(msg: &'static str) -> IoError {
    IoError::new(IoErrorKind::InvalidInput, msg)
}
