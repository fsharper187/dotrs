use alloc::string::String;
use alloc::vec::Vec;

use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};

use super::{
    WebSocketCloseStatus, WebSocketCodec, WebSocketFrameOptions, WebSocketMessage, WebSocketOpcode,
    WebSocketRole, apply_mask, reserve_vec,
};

const COMPACT_THRESHOLD_BYTES: usize = 4096;

impl WebSocketCodec {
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
            let started = frag_opcode.take().ok_or_else(|| {
                invalid_data("WebSocket フラグメント開始オペコードが失われています")
            })?;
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
        return Err(invalid_data(
            "予約ビット (RSV1/RSV2/RSV3) が 0 ではありません",
        ));
    }
    let opcode = WebSocketOpcode::from_u8(b0 & 0x0F)
        .ok_or_else(|| invalid_data("未定義の WebSocket オペコードを受信しました"))?;

    let fin = (b0 & 0x80) != 0;
    let masked = (b1 & 0x80) != 0;
    match (role, masked) {
        (WebSocketRole::Server, false) => {
            return Err(invalid_data(
                "クライアントからの WebSocket フレームにマスクがありません",
            ));
        }
        (WebSocketRole::Client, true) => {
            return Err(invalid_data(
                "サーバーからの WebSocket フレームにマスクが付与されています",
            ));
        }
        _ => {}
    }

    let len7 = b1 & 0x7F;
    if opcode.is_control() {
        if !fin {
            return Err(invalid_data(
                "分割された WebSocket コントロールフレームを受信しました",
            ));
        }
        if len7 > 125 {
            return Err(invalid_data(
                "WebSocket コントロールフレームのペイロード長が 125 バイトを超えています",
            ));
        }
        if opcode == WebSocketOpcode::Close && len7 == 1 {
            return Err(invalid_data(
                "Close フレームのペイロード長に 1 バイトは指定できません",
            ));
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
                return Err(invalid_data(
                    "16 ビット拡張ペイロード長が最小エンコードではありません",
                ));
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
                return Err(invalid_data(
                    "64 ビット拡張ペイロード長の最上位ビットが 1 です",
                ));
            }
            if val <= 65_535 {
                return Err(invalid_data(
                    "64 ビット拡張ペイロード長が最小エンコードではありません",
                ));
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

pub(super) fn parse_close_payload_parts(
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
        return Err(IoError::new(
            len_kind,
            "Close ステータスコードの読み取りに失敗しました",
        ));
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
        IoError::new(
            utf8_kind,
            "Close フレームの理由文字列が有効な UTF-8 ではありません",
        )
    })?;
    Ok(Some((WebSocketCloseStatus::from_u16(code), reason)))
}

const fn invalid_data(msg: &'static str) -> IoError {
    IoError::new(IoErrorKind::InvalidData, msg)
}
