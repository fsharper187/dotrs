use super::super::{
    Bio, MAX_TLS_PLAINTEXT, MAX_TLS_RECORD_PAYLOAD, SSL_CTRL_SET_TLSEXT_HOSTNAME,
    SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE, SSL_ERROR_ZERO_RETURN, Ssl, TLS1_2_VERSION,
    TLS1_3_VERSION, TLSEXT_NAMETYPE_HOST_NAME, clear_openssl_errors, ffi, map_openssl_error,
};
use super::TlsSession;
use crate::tls::{
    DecryptStep, HandshakeStep, SEC_E_APPLICATION_PROTOCOL_MISMATCH, SEC_E_INVALID_TOKEN,
    SEC_E_NO_CREDENTIALS, SEC_E_WRONG_PRINCIPAL, SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_2_SERVER,
    SP_PROT_TLS1_3_CLIENT, SP_PROT_TLS1_3_SERVER, SecurityStatus, TlsRole,
};
use alloc::vec::Vec;
use core::ffi::{c_int, c_long, c_uchar, c_uint, c_void};
use core::net::IpAddr;
use core::sync::atomic::Ordering;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordCheck {
    Incomplete,
    Complete(usize),
    Invalid,
}

fn inspect_next_record(data: &[u8]) -> RecordCheck {
    let Some(&[b0, b1, b2, b3, b4]) = data.get(..5) else {
        if let Some(&first) = data.first()
            && !(20..=24).contains(&first)
        {
            return RecordCheck::Invalid;
        }
        return RecordCheck::Incomplete;
    };
    if !(20..=24).contains(&b0) || b1 != 0x03 || b2 > 0x04 {
        return RecordCheck::Invalid;
    }
    let payload_len = u16::from_be_bytes([b3, b4]) as usize;
    if payload_len > MAX_TLS_RECORD_PAYLOAD {
        return RecordCheck::Invalid;
    }
    let total = 5usize.saturating_add(payload_len);
    if data.len() < total {
        RecordCheck::Incomplete
    } else {
        RecordCheck::Complete(total)
    }
}

fn drain_wbio(wbio: *mut Bio, out: &mut Vec<u8>) {
    if wbio.is_null() {
        return;
    }
    let mut buf = [0u8; 4096];
    loop {
        let Ok(cap) = c_int::try_from(buf.len()) else {
            break;
        };
        let n = unsafe { ffi::BIO_read(wbio, buf.as_mut_ptr().cast(), cap) };
        if n <= 0 {
            break;
        }
        let Ok(read_len) = usize::try_from(n) else {
            break;
        };
        let Some(slice) = buf.get(..read_len) else {
            break;
        };
        out.extend_from_slice(slice);
    }
}

fn write_to_rbio(rbio: *mut Bio, mut data: &[u8]) -> Result<(), SecurityStatus> {
    if rbio.is_null() {
        return Err(SEC_E_INVALID_TOKEN);
    }
    while !data.is_empty() {
        let chunk_len = data.len().min(c_int::MAX as usize);
        let Ok(dlen) = c_int::try_from(chunk_len) else {
            return Err(SEC_E_INVALID_TOKEN);
        };
        let n = unsafe { ffi::BIO_write(rbio, data.as_ptr().cast(), dlen) };
        if n <= 0 {
            clear_openssl_errors();
            return Err(SEC_E_INVALID_TOKEN);
        }
        let Ok(written) = usize::try_from(n) else {
            return Err(SEC_E_INVALID_TOKEN);
        };
        let Some(rest) = data.get(written..) else {
            return Err(SEC_E_INVALID_TOKEN);
        };
        data = rest;
    }
    Ok(())
}

fn to_c_string_bytes(s: &str) -> Result<Vec<u8>, SecurityStatus> {
    if s.as_bytes().contains(&0) {
        return Err(SEC_E_INVALID_TOKEN);
    }
    let mut buf = Vec::with_capacity(s.len().saturating_add(1));
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    Ok(buf)
}

fn configure_client_target(
    ssl: *mut Ssl,
    verify_certs: bool,
    target_name: Option<&str>,
) -> Result<(), SecurityStatus> {
    let Some(raw_name) = target_name.filter(|s| !s.is_empty()) else {
        return if verify_certs {
            Err(SEC_E_WRONG_PRINCIPAL)
        } else {
            Ok(())
        };
    };

    let trimmed = raw_name
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_name);

    if trimmed.parse::<IpAddr>().is_ok() {
        if verify_certs {
            let c_ip = to_c_string_bytes(trimmed)?;
            let param = unsafe { ffi::SSL_get0_param(ssl) };
            if param.is_null()
                || unsafe { ffi::X509_VERIFY_PARAM_set1_ip_asc(param, c_ip.as_ptr().cast()) } != 1
            {
                clear_openssl_errors();
                return Err(SEC_E_WRONG_PRINCIPAL);
            }
        }
        return Ok(());
    }

    let c_host = to_c_string_bytes(trimmed)?;
    if unsafe {
        ffi::SSL_ctrl(
            ssl,
            SSL_CTRL_SET_TLSEXT_HOSTNAME,
            TLSEXT_NAMETYPE_HOST_NAME,
            c_host.as_ptr() as *mut c_void,
        )
    } != 1
    {
        clear_openssl_errors();
        return Err(SEC_E_INVALID_TOKEN);
    }

    if verify_certs && unsafe { ffi::SSL_set1_host(ssl, c_host.as_ptr().cast()) } != 1 {
        clear_openssl_errors();
        return Err(SEC_E_WRONG_PRINCIPAL);
    }

    Ok(())
}

impl TlsSession {
    fn finalize_handshake(&mut self) -> Result<(), SecurityStatus> {
        let state = self.state.get_mut();
        let mut alpn_ptr: *const c_uchar = core::ptr::null();
        let mut alpn_len: c_uint = 0;
        unsafe {
            ffi::SSL_get0_alpn_selected(state.ssl, &mut alpn_ptr, &mut alpn_len);
        }
        if !alpn_ptr.is_null() && alpn_len > 0 {
            let slice = unsafe { core::slice::from_raw_parts(alpn_ptr, alpn_len as usize) };
            state.negotiated_alpn = Some(slice.to_vec());
        }

        if self.role == TlsRole::Server && !self.verify_certs {
            state.peer_cert_present = false;
        } else {
            let peer = unsafe { ffi::SSL_get1_peer_certificate(state.ssl) };
            if !peer.is_null() {
                unsafe {
                    ffi::X509_free(peer);
                }
                state.peer_cert_present = true;
            } else {
                state.peer_cert_present = false;
                if self.require_peer_cert {
                    return Err(SEC_E_NO_CREDENTIALS);
                }
            }
        }

        state.handshake_complete = true;
        Ok(())
    }

    fn map_handshake_failure(&self, ssl: *const Ssl, ssl_err: c_int) -> SecurityStatus {
        if self
            .alpn_state
            .as_ref()
            .is_some_and(|s| s.rejected.load(Ordering::Acquire))
        {
            clear_openssl_errors();
            return SEC_E_APPLICATION_PROTOCOL_MISMATCH;
        }
        map_openssl_error(ssl, self.verify_certs, ssl_err)
    }

    /// TLS ハンドシェイクを 1 ステップ進めます。
    pub fn step_handshake(
        &mut self,
        target_name: Option<&str>,
        in_data: &[u8],
        out_token: &mut Vec<u8>,
    ) -> Result<HandshakeStep, SecurityStatus> {
        let state = self.state.get_mut();
        if state.handshake_complete {
            return Ok(HandshakeStep::Complete { consumed: 0 });
        }

        if !state.handshake_started {
            if self.role == TlsRole::Client {
                configure_client_target(state.ssl, self.verify_certs, target_name)?;
            }
            state.handshake_started = true;

            if self.role == TlsRole::Client && in_data.is_empty() {
                clear_openssl_errors();
                let rc = unsafe { ffi::SSL_do_handshake(state.ssl) };
                drain_wbio(state.wbio, out_token);
                if rc == 1 {
                    self.finalize_handshake()?;
                    return Ok(HandshakeStep::Complete { consumed: 0 });
                }
                let ssl_err = unsafe { ffi::SSL_get_error(state.ssl, rc) };
                if ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE {
                    clear_openssl_errors();
                    return if out_token.is_empty() {
                        Ok(HandshakeStep::NeedMoreData)
                    } else {
                        Ok(HandshakeStep::Continue { consumed: 0 })
                    };
                }
                let ssl_ptr = state.ssl;
                return Err(self.map_handshake_failure(ssl_ptr, ssl_err));
            }
        }

        if in_data.is_empty() {
            return Ok(HandshakeStep::NeedMoreData);
        }

        let mut consumed = 0usize;
        loop {
            let Some(rest) = in_data.get(consumed..) else {
                break;
            };
            if rest.is_empty() {
                break;
            }
            let feed_len = match inspect_next_record(rest) {
                RecordCheck::Incomplete => break,
                RecordCheck::Complete(len) => len,
                RecordCheck::Invalid => rest.len(),
            };
            let Some(chunk) = rest.get(..feed_len) else {
                break;
            };

            write_to_rbio(state.rbio, chunk)?;
            consumed = consumed.saturating_add(feed_len);

            clear_openssl_errors();
            let rc = unsafe { ffi::SSL_do_handshake(state.ssl) };
            drain_wbio(state.wbio, out_token);
            if rc == 1 {
                self.finalize_handshake()?;
                return Ok(HandshakeStep::Complete { consumed });
            }

            let ssl_err = unsafe { ffi::SSL_get_error(state.ssl, rc) };
            if ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE {
                clear_openssl_errors();
                continue;
            }
            let ssl_ptr = state.ssl;
            return Err(self.map_handshake_failure(ssl_ptr, ssl_err));
        }

        if consumed == 0 && out_token.is_empty() {
            Ok(HandshakeStep::NeedMoreData)
        } else {
            Ok(HandshakeStep::Continue { consumed })
        }
    }

    /// 平文を最大 1 TLS レコード分暗号化し、消費した平文バイト数を返します。
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        out_record: &mut Vec<u8>,
    ) -> Result<usize, SecurityStatus> {
        if plaintext.is_empty() {
            return Ok(0);
        }
        let state = unsafe { &mut *self.state.get() };
        let chunk_len = plaintext.len().min(MAX_TLS_PLAINTEXT);
        let Ok(num) = c_int::try_from(chunk_len) else {
            return Err(SEC_E_INVALID_TOKEN);
        };

        clear_openssl_errors();
        let rc = unsafe { ffi::SSL_write(state.ssl, plaintext.as_ptr().cast(), num) };
        if rc <= 0 {
            let ssl_err = unsafe { ffi::SSL_get_error(state.ssl, rc) };
            return Err(map_openssl_error(state.ssl, self.verify_certs, ssl_err));
        }

        let Ok(written) = usize::try_from(rc) else {
            return Err(SEC_E_INVALID_TOKEN);
        };
        drain_wbio(state.wbio, out_record);
        Ok(written)
    }

    /// 受信済み暗号化バッファから先頭の 1 TLS レコードを復号します。
    pub fn decrypt(
        &mut self,
        in_data: &[u8],
        out_plaintext: &mut Vec<u8>,
    ) -> Result<DecryptStep, SecurityStatus> {
        if in_data.is_empty() {
            return Ok(DecryptStep::NeedMoreData);
        }
        let state = unsafe { &mut *self.state.get() };
        if state.peer_closed {
            return Ok(DecryptStep::Closed);
        }

        let feed_len = match inspect_next_record(in_data) {
            RecordCheck::Incomplete => return Ok(DecryptStep::NeedMoreData),
            RecordCheck::Complete(len) => len,
            RecordCheck::Invalid => in_data.len(),
        };
        let Some(chunk) = in_data.get(..feed_len) else {
            return Ok(DecryptStep::NeedMoreData);
        };
        write_to_rbio(state.rbio, chunk)?;

        let mut buf = [0u8; 4096];
        loop {
            let Ok(cap) = c_int::try_from(buf.len()) else {
                return Err(SEC_E_INVALID_TOKEN);
            };
            clear_openssl_errors();
            let rc = unsafe { ffi::SSL_read(state.ssl, buf.as_mut_ptr().cast(), cap) };
            if rc > 0 {
                let Ok(read_len) = usize::try_from(rc) else {
                    return Err(SEC_E_INVALID_TOKEN);
                };
                let Some(slice) = buf.get(..read_len) else {
                    return Err(SEC_E_INVALID_TOKEN);
                };
                out_plaintext.extend_from_slice(slice);
                continue;
            }

            let ssl_err = unsafe { ffi::SSL_get_error(state.ssl, rc) };
            if ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE {
                clear_openssl_errors();
                return Ok(DecryptStep::Data { consumed: feed_len });
            }
            if ssl_err == SSL_ERROR_ZERO_RETURN {
                clear_openssl_errors();
                state.peer_closed = true;
                return if out_plaintext.is_empty() {
                    Ok(DecryptStep::Closed)
                } else {
                    Ok(DecryptStep::Data { consumed: feed_len })
                };
            }
            return Err(map_openssl_error(state.ssl, self.verify_certs, ssl_err));
        }
    }

    /// ポストハンドシェイク（TLS 1.3 `NewSessionTicket` 等）または再ネゴシエーションを開始します。
    pub fn begin_renegotiate(
        &mut self,
        _out_token: &mut Vec<u8>,
    ) -> Result<HandshakeStep, SecurityStatus> {
        Ok(HandshakeStep::Complete { consumed: 0 })
    }

    /// TLS `close_notify` アラートトークンを生成します。
    pub fn build_shutdown_token(&mut self, out_token: &mut Vec<u8>) -> Result<(), SecurityStatus> {
        let state = self.state.get_mut();
        if state.ssl.is_null() {
            return Ok(());
        }
        clear_openssl_errors();
        let rc = unsafe { ffi::SSL_shutdown(state.ssl) };
        drain_wbio(state.wbio, out_token);
        if rc >= 0 {
            clear_openssl_errors();
            return Ok(());
        }
        let ssl_err = unsafe { ffi::SSL_get_error(state.ssl, rc) };
        if ssl_err == SSL_ERROR_WANT_READ
            || ssl_err == SSL_ERROR_WANT_WRITE
            || ssl_err == SSL_ERROR_ZERO_RETURN
        {
            clear_openssl_errors();
            return Ok(());
        }
        Err(map_openssl_error(state.ssl, self.verify_certs, ssl_err))
    }

    /// ネゴシエートされた TLS プロトコルフラグを返します。
    pub fn negotiated_protocol(&self) -> Option<u32> {
        let state = unsafe { &*self.state.get() };
        if !state.handshake_complete || state.ssl.is_null() {
            return None;
        }
        let ver = c_long::from(unsafe { ffi::SSL_version(state.ssl) });
        match (ver, self.role) {
            (TLS1_3_VERSION, TlsRole::Client) => Some(SP_PROT_TLS1_3_CLIENT),
            (TLS1_3_VERSION, TlsRole::Server) => Some(SP_PROT_TLS1_3_SERVER),
            (TLS1_2_VERSION, TlsRole::Client) => Some(SP_PROT_TLS1_2_CLIENT),
            (TLS1_2_VERSION, TlsRole::Server) => Some(SP_PROT_TLS1_2_SERVER),
            _ => None,
        }
    }
    /// ネゴシエートされた ALPN プロトコル識別子を返します。
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        let state = unsafe { &*self.state.get() };
        state.negotiated_alpn.as_deref()
    }

    /// ピア証明書が提示され検証済みかどうかを返します。
    pub fn peer_certificate_present(&self) -> bool {
        let state = unsafe { &*self.state.get() };
        state.peer_cert_present
    }
}
