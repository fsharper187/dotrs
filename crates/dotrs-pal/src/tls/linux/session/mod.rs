mod io;

use super::{
    AlpnServerState, Bio, CertificateContext, ERR_LIB_X509, SSL_CTRL_EXTRA_CHAIN_CERT,
    SSL_CTRL_SET_MAX_PROTO_VERSION, SSL_CTRL_SET_MIN_PROTO_VERSION,
    SSL_VERIFY_FAIL_IF_NO_PEER_CERT, SSL_VERIFY_NONE, SSL_VERIFY_PEER, Ssl, SslCtx, SslMethod,
    TLS1_2_VERSION, TLS1_3_VERSION, X509, X509_R_CERT_ALREADY_IN_HASH_TABLE, X509Store,
    alpn_select_callback, clear_openssl_errors, ffi,
};
use crate::tls::{
    PalClientAuth, SEC_E_ALGORITHM_MISMATCH, SEC_E_INVALID_TOKEN, SEC_E_UNTRUSTED_ROOT,
    SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_2_SERVER, SP_PROT_TLS1_3_CLIENT, SP_PROT_TLS1_3_SERVER,
    SecurityStatus, TlsClientSessionConfig, TlsRole, TlsServerSessionConfig,
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::ffi::{c_uint, c_void};
use core::sync::atomic::AtomicBool;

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

    let r = unsafe {
        ffi::SSL_CTX_ctrl(
            ctx,
            SSL_CTRL_SET_MIN_PROTO_VERSION,
            min_ver,
            core::ptr::null_mut(),
        )
    };
    let w = unsafe {
        ffi::SSL_CTX_ctrl(
            ctx,
            SSL_CTRL_SET_MAX_PROTO_VERSION,
            max_ver,
            core::ptr::null_mut(),
        )
    };
    if r != 1 || w != 1 {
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
            unsafe { ffi::SSL_CTX_free(self.0) };
            self.0 = core::ptr::null_mut();
        }
    }
}

fn create_ssl_ctx(
    method: *const SslMethod,
    enabled_protocols: u32,
) -> Result<SslCtxGuard, SecurityStatus> {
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
    Ok(ctx_guard)
}

struct SslState {
    ssl: *mut Ssl,
    rbio: *mut Bio,
    wbio: *mut Bio,
    handshake_started: bool,
    handshake_complete: bool,
    peer_closed: bool,
    negotiated_alpn: Option<Vec<u8>>,
    peer_cert_present: bool,
}

fn apply_local_certificate(
    ctx: *mut SslCtx,
    cert: &CertificateContext,
) -> Result<(), SecurityStatus> {
    if unsafe { ffi::SSL_CTX_use_certificate(ctx, cert.x509) } != 1
        || unsafe { ffi::SSL_CTX_use_PrivateKey(ctx, cert.pkey) } != 1
        || unsafe { ffi::SSL_CTX_check_private_key(ctx) } != 1
    {
        clear_openssl_errors();
        return Err(SEC_E_INVALID_TOKEN);
    }
    for &ca in &cert.chain {
        if unsafe { ffi::X509_up_ref(ca) } != 1 {
            clear_openssl_errors();
            return Err(SEC_E_INVALID_TOKEN);
        }
        if unsafe { ffi::SSL_CTX_ctrl(ctx, SSL_CTRL_EXTRA_CHAIN_CERT, 0, ca.cast()) } != 1 {
            unsafe { ffi::X509_free(ca) };
            clear_openssl_errors();
            return Err(SEC_E_INVALID_TOKEN);
        }
    }
    Ok(())
}

fn add_cert_to_store(store: *mut X509Store, cert: *mut X509) -> Result<(), SecurityStatus> {
    if unsafe { ffi::X509_STORE_add_cert(store, cert) } == 1 {
        return Ok(());
    }
    let peek = unsafe { ffi::ERR_peek_error() };
    clear_openssl_errors();
    let lib = ((peek >> 23) & 0xFF) as u32;
    let reason = (peek & 0x7F_FFFF) as u32;
    if lib == ERR_LIB_X509 && reason == X509_R_CERT_ALREADY_IN_HASH_TABLE {
        return Ok(());
    }
    Err(SEC_E_UNTRUSTED_ROOT)
}

fn create_ssl_state(ctx: *mut SslCtx, role: TlsRole) -> Result<SslState, SecurityStatus> {
    let ssl = unsafe { ffi::SSL_new(ctx) };
    if ssl.is_null() {
        clear_openssl_errors();
        return Err(SEC_E_INVALID_TOKEN);
    }

    let bio_method = unsafe { ffi::BIO_s_mem() };
    let rbio = if bio_method.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { ffi::BIO_new(bio_method) }
    };
    let wbio = if rbio.is_null() {
        core::ptr::null_mut()
    } else {
        unsafe { ffi::BIO_new(bio_method) }
    };
    if wbio.is_null() {
        if !rbio.is_null() {
            unsafe { ffi::BIO_free(rbio) };
        }
        unsafe { ffi::SSL_free(ssl) };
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
        negotiated_alpn: None,
        peer_cert_present: false,
    })
}

/// Linux OpenSSL 3.x メモリ BIO 暗号化セッションのステートマシン（I/O 非依存）
pub struct TlsSession {
    role: TlsRole,
    verify_certs: bool,
    require_peer_cert: bool,
    ctx: *mut SslCtx,
    state: UnsafeCell<SslState>,
    alpn_state: Option<Box<AlpnServerState>>,
}

// 各 TlsSession は独立した SSL / SSL_CTX / BIO の排他的所有権を持つため、スレッド間移動が安全。
unsafe impl Send for TlsSession {}

impl TlsSession {
    /// クライアント用 OpenSSL セッションを初期化します。
    pub fn new_client(verify_certs: bool, enabled_protocols: u32) -> Result<Self, SecurityStatus> {
        let cfg = TlsClientSessionConfig {
            verify_certs,
            enabled_protocols,
            client_cert: None,
            custom_roots: None,
            alpn_wire: &[],
        };
        Self::new_client_with_config(&cfg)
    }

    /// 拡張設定付きでクライアント用 OpenSSL セッションを初期化します。
    pub fn new_client_with_config(
        cfg: &TlsClientSessionConfig<'_>,
    ) -> Result<Self, SecurityStatus> {
        clear_openssl_errors();
        let ctx_guard = create_ssl_ctx(unsafe { ffi::TLS_client_method() }, cfg.enabled_protocols)?;

        if cfg.verify_certs {
            let has_custom_roots = cfg.custom_roots.is_some_and(|r| !r.is_empty());
            if unsafe { ffi::SSL_CTX_set_default_verify_paths(ctx_guard.0) } != 1 {
                clear_openssl_errors();
                if !has_custom_roots {
                    return Err(SEC_E_UNTRUSTED_ROOT);
                }
            }
            if let Some(roots) = cfg.custom_roots.filter(|r| !r.is_empty()) {
                let store = unsafe { ffi::SSL_CTX_get_cert_store(ctx_guard.0) };
                if store.is_null() {
                    clear_openssl_errors();
                    return Err(SEC_E_UNTRUSTED_ROOT);
                }
                for &cert in roots.certs() {
                    add_cert_to_store(store, cert)?;
                }
            }
            unsafe { ffi::SSL_CTX_set_verify(ctx_guard.0, SSL_VERIFY_PEER, None) };
        } else {
            unsafe { ffi::SSL_CTX_set_verify(ctx_guard.0, SSL_VERIFY_NONE, None) };
        }

        if let Some(client_cert) = cfg.client_cert {
            apply_local_certificate(ctx_guard.0, client_cert)?;
        }

        if !cfg.alpn_wire.is_empty() {
            let alpn_len =
                c_uint::try_from(cfg.alpn_wire.len()).map_err(|_| SEC_E_INVALID_TOKEN)?;
            // SSL_CTX_set_alpn_protos は 0 が成功、非 0 が失敗
            if unsafe {
                ffi::SSL_CTX_set_alpn_protos(ctx_guard.0, cfg.alpn_wire.as_ptr(), alpn_len)
            } != 0
            {
                clear_openssl_errors();
                return Err(SEC_E_INVALID_TOKEN);
            }
        }

        let state = create_ssl_state(ctx_guard.0, TlsRole::Client)?;
        Ok(Self {
            role: TlsRole::Client,
            verify_certs: cfg.verify_certs,
            require_peer_cert: false,
            ctx: ctx_guard.into_raw(),
            state: UnsafeCell::new(state),
            alpn_state: None,
        })
    }

    /// サーバー用 OpenSSL セッションを初期化します。
    pub fn new_server(
        cert: &CertificateContext,
        enabled_protocols: u32,
    ) -> Result<Self, SecurityStatus> {
        let cfg = TlsServerSessionConfig {
            cert,
            enabled_protocols,
            client_auth: PalClientAuth::None,
            client_cas: None,
            alpn_wire: &[],
        };
        Self::new_server_with_config(&cfg)
    }

    /// 拡張設定付きでサーバー用 OpenSSL セッションを初期化します。
    pub fn new_server_with_config(
        cfg: &TlsServerSessionConfig<'_>,
    ) -> Result<Self, SecurityStatus> {
        clear_openssl_errors();
        let ctx_guard = create_ssl_ctx(unsafe { ffi::TLS_server_method() }, cfg.enabled_protocols)?;
        apply_local_certificate(ctx_guard.0, cfg.cert)?;

        let (verify_certs, require_peer_cert) = match cfg.client_auth {
            PalClientAuth::None => {
                unsafe { ffi::SSL_CTX_set_verify(ctx_guard.0, SSL_VERIFY_NONE, None) };
                (false, false)
            }
            PalClientAuth::Optional | PalClientAuth::Required => {
                if let Some(cas) = cfg.client_cas.filter(|r| !r.is_empty()) {
                    let store = unsafe { ffi::SSL_CTX_get_cert_store(ctx_guard.0) };
                    if store.is_null() {
                        clear_openssl_errors();
                        return Err(SEC_E_UNTRUSTED_ROOT);
                    }
                    for &ca in cas.certs() {
                        add_cert_to_store(store, ca)?;
                        if unsafe { ffi::SSL_CTX_add_client_CA(ctx_guard.0, ca) } != 1 {
                            clear_openssl_errors();
                            return Err(SEC_E_UNTRUSTED_ROOT);
                        }
                    }
                } else if unsafe { ffi::SSL_CTX_set_default_verify_paths(ctx_guard.0) } != 1 {
                    clear_openssl_errors();
                    return Err(SEC_E_UNTRUSTED_ROOT);
                }
                let is_req = cfg.client_auth == PalClientAuth::Required;
                let mode = if is_req {
                    SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
                } else {
                    SSL_VERIFY_PEER
                };
                unsafe { ffi::SSL_CTX_set_verify(ctx_guard.0, mode, None) };
                (true, is_req)
            }
        };

        let alpn_state = if !cfg.alpn_wire.is_empty() {
            let boxed = Box::new(AlpnServerState {
                wire: cfg.alpn_wire.to_vec(),
                rejected: AtomicBool::new(false),
            });
            let arg = (&*boxed as *const AlpnServerState) as *mut c_void;
            unsafe {
                ffi::SSL_CTX_set_alpn_select_cb(ctx_guard.0, Some(alpn_select_callback), arg)
            };
            Some(boxed)
        } else {
            None
        };

        let state = create_ssl_state(ctx_guard.0, TlsRole::Server)?;
        Ok(Self {
            role: TlsRole::Server,
            verify_certs,
            require_peer_cert,
            ctx: ctx_guard.into_raw(),
            state: UnsafeCell::new(state),
            alpn_state,
        })
    }
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        let state = self.state.get_mut();
        if !state.ssl.is_null() {
            unsafe { ffi::SSL_free(state.ssl) };
            state.ssl = core::ptr::null_mut();
            state.rbio = core::ptr::null_mut();
            state.wbio = core::ptr::null_mut();
        }
        if !self.ctx.is_null() {
            unsafe { ffi::SSL_CTX_free(self.ctx) };
            self.ctx = core::ptr::null_mut();
        }
        self.alpn_state = None;
    }
}
