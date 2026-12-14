use super::{
    Bio, CertificateContext, MAX_TLS_PLAINTEXT, MAX_TLS_RECORD_PAYLOAD,
    SSL_CTRL_EXTRA_CHAIN_CERT, SSL_CTRL_SET_MAX_PROTO_VERSION, SSL_CTRL_SET_MIN_PROTO_VERSION,
    SSL_CTRL_SET_TLSEXT_HOSTNAME, SSL_ERROR_WANT_READ, SSL_ERROR_WANT_WRITE,
    SSL_ERROR_ZERO_RETURN, SSL_VERIFY_NONE, SSL_VERIFY_PEER, Ssl, SslCtx, TLS1_2_VERSION,
    TLS1_3_VERSION, TLSEXT_NAMETYPE_HOST_NAME, clear_openssl_errors, ffi, map_openssl_error,
};
use crate::tls::{
    DecryptStep, HandshakeStep, SEC_E_ALGORITHM_MISMATCH, SEC_E_INVALID_TOKEN,
    SEC_E_UNTRUSTED_ROOT, SEC_E_WRONG_PRINCIPAL, SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_2_SERVER,
    SP_PROT_TLS1_3_CLIENT, SP_PROT_TLS1_3_SERVER, SecurityStatus, TlsRole,
};
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::{c_int, c_long, c_void};
use core::net::IpAddr;

fn configure_protocol_versions(
    ctx: *mut SslCtx,
    enabled_protocols: u32,
) -> Result<(), SecurityStatus> {
    let (min_ver, max_ver) = if enabled_protocols == 0 {
        (TLS1_2_VERSION, TLS1_3_VERSION)
    } else {
        let allow_12 = (enabled_protocols & (SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_2_SERVER)) != 0;
        let allow_13 = (enabled_protocols & (SP_PROT_TLS1_3_CLIENT | SP_PROT_TLS1_3_SERVER)) != 0;
        match (allow_12, allow_13) {
            (true, true) => (TLS1_2_VERSION, TLS1_3_VERSION),
            (true, false) => (TLS1_2_VERSION, TLS1_2_VERSION),
            (false, true) => (TLS1_3_VERSION, TLS1_3_VERSION),
            (false, false) => return Err(SEC_E_ALGORITHM_MISMATCH),
        }
    };

    if unsafe {
        ffi::SSL_CTX_ctrl(
            ctx,
            SSL_CTRL_SET_MIN_PROTO_VERSION,
            min_ver,
            core::ptr::null_mut(),
        )
    } != 1
        || unsafe {
            ffi::SSL_CTX_ctrl(
                ctx,
                SSL_CTRL_SET_MAX_PROTO_VERSION,
                max_ver,
                core::ptr::null_mut(),
            )
        } != 1
    {
        clear_openssl_errors();
        return Err(SEC_E_ALGORITHM_MISMATCH);
    }
    Ok(())
}

struct SslCtxGuard(*mut SslCtx);

impl SslCtxGuard {
    fn into_raw(mut self) -> *mut SslCtx {
        let ptr = self.0;
        self.0 = core::ptr::null_mut();
        ptr
    }
}

impl Drop for SslCtxGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                ffi::SSL_CTX_free(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

struct SslState {
    ssl: *mut Ssl,
    rbio: *mut Bio,
    wbio: *mut Bio,
    handshake_started: bool,
    handshake_complete: bool,
    peer_closed: bool,
}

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

fn create_ssl_state(ctx: *mut SslCtx, role: TlsRole) -> Result<SslState, SecurityStatus> {
    let ssl = unsafe { ffi::SSL_new(ctx) };
    if ssl.is_null() {
        clear_openssl_errors();
        return Err(SEC_E_INVALID_TOKEN);
    }

    let bio_method = unsafe { ffi::BIO_s_mem() };
    if bio_method.is_null() {
        unsafe {
            ffi::SSL_free(ssl);
        }
        clear_openssl_errors();
        return Err(SEC_E_INVALID_TOKEN);
    }

    let rbio = unsafe { ffi::BIO_new(bio_method) };
    if rbio.is_null() {
        unsafe {
            ffi::SSL_free(ssl);
        }
        clear_openssl_errors();
        return Err(SEC_E_INVALID_TOKEN);
    }

    let wbio = unsafe { ffi::BIO_new(bio_method) };
    if wbio.is_null() {
        unsafe {
            ffi::BIO_free(rbio);
            ffi::SSL_free(ssl);
        }
        clear_openssl_errors();
        return Err(SEC_E_INVALID_TOKEN);
    }

    // SSL_set_bio により rbio / wbio の所有権は ssl へ移譲される
    unsafe {
        ffi::SSL_set_bio(ssl, rbio, wbio);
        match role {
            TlsRole::Client => ffi::SSL_set_connect_state(ssl),
            TlsRole::Server => ffi::SSL_set_accept_state(ssl),
        }
    }

    Ok(SslState {
        ssl,
        rbio,
        wbio,
        handshake_started: false,
        handshake_complete: false,
        peer_closed: false,
    })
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

/// Linux OpenSSL 3.x メモリ BIO 暗号化セッションのステートマシン（I/O 非依存）
pub struct TlsSession {
    role: TlsRole,
    verify_certs: bool,
    ctx: *mut SslCtx,
    state: UnsafeCell<SslState>,
}

// 各 TlsSession は独立した SSL / SSL_CTX / BIO の排他的所有権を持つため、スレッド間移動が安全。
unsafe impl Send for TlsSession {}

impl TlsSession {
    /// クライアント用 OpenSSL セッションを初期化します。
    pub fn new_client(verify_certs: bool, enabled_protocols: u32) -> Result<Self, SecurityStatus> {
        clear_openssl_errors();
        let method = unsafe { ffi::TLS_client_method() };
        if method.is_null() {
            clear_openssl_errors();
            return Err(SEC_E_INVALID_TOKEN);
        }
        let ctx = unsafe { ffi::SSL_CTX_new(method) };
        if ctx.is_null() {
            clear_openssl_errors();
            return Err(SEC_E_INVALID_TOKEN);
        }
        let ctx_guard = SslCtxGuard(ctx);

        configure_protocol_versions(ctx_guard.0, enabled_protocols)?;

        if verify_certs {
            if unsafe { ffi::SSL_CTX_set_default_verify_paths(ctx_guard.0) } != 1 {
                clear_openssl_errors();
                return Err(SEC_E_UNTRUSTED_ROOT);
            }
            unsafe {
                ffi::SSL_CTX_set_verify(ctx_guard.0, SSL_VERIFY_PEER, None);
            }
        } else {
            unsafe {
                ffi::SSL_CTX_set_verify(ctx_guard.0, SSL_VERIFY_NONE, None);
            }
        }

        let state = create_ssl_state(ctx_guard.0, TlsRole::Client)?;
        Ok(Self {
            role: TlsRole::Client,
            verify_certs,
            ctx: ctx_guard.into_raw(),
            state: UnsafeCell::new(state),
        })
    }

    /// サーバー用 OpenSSL セッションを初期化します。
    pub fn new_server(
        cert: &CertificateContext,
        enabled_protocols: u32,
    ) -> Result<Self, SecurityStatus> {
        clear_openssl_errors();
        let method = unsafe { ffi::TLS_server_method() };
        if method.is_null() {
            clear_openssl_errors();
            return Err(SEC_E_INVALID_TOKEN);
        }
        let ctx = unsafe { ffi::SSL_CTX_new(method) };
        if ctx.is_null() {
            clear_openssl_errors();
            return Err(SEC_E_INVALID_TOKEN);
        }
        let ctx_guard = SslCtxGuard(ctx);

        configure_protocol_versions(ctx_guard.0, enabled_protocols)?;

        if unsafe { ffi::SSL_CTX_use_certificate(ctx_guard.0, cert.x509) } != 1
            || unsafe { ffi::SSL_CTX_use_PrivateKey(ctx_guard.0, cert.pkey) } != 1
            || unsafe { ffi::SSL_CTX_check_private_key(ctx_guard.0) } != 1
        {
            clear_openssl_errors();
            return Err(SEC_E_INVALID_TOKEN);
        }

        for &ca in &cert.chain {
            if unsafe { ffi::X509_up_ref(ca) } != 1 {
                clear_openssl_errors();
                return Err(SEC_E_INVALID_TOKEN);
            }
            if unsafe {
                ffi::SSL_CTX_ctrl(
                    ctx_guard.0,
                    SSL_CTRL_EXTRA_CHAIN_CERT,
                    0,
                    ca.cast(),
                )
            } != 1
            {
                unsafe {
                    ffi::X509_free(ca);
                }
                clear_openssl_errors();
                return Err(SEC_E_INVALID_TOKEN);
            }
        }

        let state = create_ssl_state(ctx_guard.0, TlsRole::Server)?;
        Ok(Self {
            role: TlsRole::Server,
            verify_certs: false,
            ctx: ctx_guard.into_raw(),
            state: UnsafeCell::new(state),
        })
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
                    state.handshake_complete = true;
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
                return Err(map_openssl_error(state.ssl, self.verify_certs, ssl_err));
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
                state.handshake_complete = true;
                return Ok(HandshakeStep::Complete { consumed });
            }

            let ssl_err = unsafe { ffi::SSL_get_error(state.ssl, rc) };
            if ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE {
                clear_openssl_errors();
                continue;
            }
            return Err(map_openssl_error(state.ssl, self.verify_certs, ssl_err));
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
        &self,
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
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        if !state.ssl.is_null() {
            unsafe {
                ffi::SSL_free(state.ssl);
            }
            state.ssl = core::ptr::null_mut();
            state.rbio = core::ptr::null_mut();
            state.wbio = core::ptr::null_mut();
        }
        if !self.ctx.is_null() {
            unsafe {
                ffi::SSL_CTX_free(self.ctx);
            }
            self.ctx = core::ptr::null_mut();
        }
    }
}
