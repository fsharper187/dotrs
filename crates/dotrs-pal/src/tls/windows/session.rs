use super::cert::{
    CertContextGuard, CertStoreGuard, SchannelBinding, verify_client_cert,
    verify_server_cert_with_roots,
};
use super::{
    ASC_FLAGS, ASC_REQ_MUTUAL_AUTH, AcceptSecurityContext, AcquireCredentialsHandleW,
    ApplyControlToken, CertificateContext, CompleteAuthToken, DecryptMessage,
    DeleteSecurityContext, EncryptMessage, FreeContextBuffer, FreeCredentialsHandle, ISC_FLAGS,
    InitializeSecurityContextW, PROTO_NEGO_EXT_ALPN, PROTO_NEGO_STATUS_SUCCESS,
    QueryContextAttributesW, SCH_CRED_AUTO_CRED_VALIDATION, SCH_CRED_MANUAL_CRED_VALIDATION,
    SCH_CRED_NO_DEFAULT_CREDS, SCH_CRED_NO_SERVERNAME_CHECK, SCH_CRED_USE_SUPPLIED_CREDS,
    SCH_USE_STRONG_CRYPTO, SCHANNEL_CRED, SCHANNEL_CRED_VERSION, SCHANNEL_SHUTDOWN,
    SEC_I_INCOMPLETE_CREDENTIALS, SECBUFFER_APPLICATION_PROTOCOLS, SECBUFFER_DATA,
    SECBUFFER_EMPTY, SECBUFFER_EXTRA,
    SECBUFFER_STREAM_HEADER, SECBUFFER_STREAM_TRAILER, SECBUFFER_TOKEN, SECBUFFER_VERSION,
    SECPKG_ATTR_APPLICATION_PROTOCOL, SECPKG_ATTR_CONNECTION_INFO, SECPKG_ATTR_REMOTE_CERT_CONTEXT,
    SECPKG_ATTR_STREAM_SIZES, SECPKG_CRED_INBOUND, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP,
    SecBuffer, SecBufferDesc, SecHandle, SecPkgContext_ApplicationProtocol,
    SecPkgContext_ConnectionInfo, SecPkgContext_StreamSizes, UNISP_NAME_W, to_wide_null,
};
use crate::tls::{
    DecryptStep, HandshakeStep, PalClientAuth, SEC_E_INCOMPLETE_MESSAGE, SEC_E_INVALID_TOKEN,
    SEC_E_NO_CREDENTIALS, SEC_E_OK, SEC_E_UNTRUSTED_ROOT, SEC_E_WRONG_PRINCIPAL,
    SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTEXT_EXPIRED,
    SEC_I_CONTINUE_NEEDED, SEC_I_RENEGOTIATE, SecurityStatus, TlsClientSessionConfig, TlsRole,
    TlsServerSessionConfig,
};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;

const fn empty_sec_buffer() -> SecBuffer {
    SecBuffer {
        cbBuffer: 0,
        BufferType: SECBUFFER_EMPTY,
        pvBuffer: core::ptr::null_mut(),
    }
}

fn acquire_schannel_credentials(
    cred_use: u32,
    cert_ptr: Option<*const c_void>,
    enabled_protocols: u32,
    flags: u32,
) -> Result<SecHandle, SecurityStatus> {
    let raw_cert = cert_ptr.unwrap_or(core::ptr::null());
    let mut cred_data = SCHANNEL_CRED {
        dwVersion: SCHANNEL_CRED_VERSION,
        cCreds: u32::from(cert_ptr.is_some()),
        paCred: if cert_ptr.is_some() {
            &raw_cert as *const *const c_void
        } else {
            core::ptr::null()
        },
        hRootStore: core::ptr::null_mut(),
        cMappers: 0,
        aphMappers: core::ptr::null_mut(),
        cSupportedAlgs: 0,
        palgSupportedAlgs: core::ptr::null_mut(),
        grbitEnabledProtocols: enabled_protocols,
        dwMinimumCipherStrength: 0,
        dwMaximumCipherStrength: 0,
        dwSessionLifespan: 0,
        dwFlags: flags,
        dwCredFormat: 0,
    };
    let mut cred = SecHandle::invalid();
    let mut expiry: i64 = 0;
    let status = unsafe {
        AcquireCredentialsHandleW(
            core::ptr::null(),
            UNISP_NAME_W.as_ptr(),
            cred_use,
            core::ptr::null_mut(),
            &mut cred_data as *mut SCHANNEL_CRED as *mut c_void,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut cred,
            &mut expiry,
        )
    };
    if status != SEC_E_OK {
        return Err(status);
    }
    Ok(cred)
}

fn drain_out_sec_buffer(out_buffers: &[SecBuffer], out_token: &mut Vec<u8>) {
    if let Some(out_buf) = out_buffers.first()
        && !out_buf.pvBuffer.is_null()
    {
        if out_buf.cbBuffer > 0 {
            let slice = unsafe {
                core::slice::from_raw_parts(
                    out_buf.pvBuffer as *const u8,
                    out_buf.cbBuffer as usize,
                )
            };
            out_token.extend_from_slice(slice);
        }
        unsafe { FreeContextBuffer(out_buf.pvBuffer) };
    }
}

fn free_out_sec_buffer(out_buffers: &[SecBuffer]) {
    if let Some(out_buf) = out_buffers.first()
        && !out_buf.pvBuffer.is_null()
    {
        unsafe { FreeContextBuffer(out_buf.pvBuffer) };
    }
}

fn build_alpn_sec_buffer(alpn_wire: &[u8]) -> Result<Vec<u8>, SecurityStatus> {
    if alpn_wire.is_empty() {
        return Ok(Vec::new());
    }
    let list_size = u16::try_from(alpn_wire.len()).map_err(|_| SEC_E_INVALID_TOKEN)?;
    let ext_size = 4u32.saturating_add(2).saturating_add(u32::from(list_size));
    let mut buf = Vec::with_capacity(10usize.saturating_add(alpn_wire.len()));
    buf.extend_from_slice(&ext_size.to_le_bytes());
    buf.extend_from_slice(&PROTO_NEGO_EXT_ALPN.to_le_bytes());
    buf.extend_from_slice(&list_size.to_le_bytes());
    buf.extend_from_slice(alpn_wire);
    Ok(buf)
}

/// OS 標準 TLS（Windows SChannel）暗号化セッションのステートマシン（I/O 非依存）
pub struct TlsSession {
    role: TlsRole,
    verify_certs: bool,
    client_auth: PalClientAuth,
    cred: SecHandle,
    context: SecHandle,
    stream_sizes: SecPkgContext_StreamSizes,
    trust_store: Option<CertStoreGuard>,
    alpn_sec_buf: Vec<u8>,
    negotiated_alpn: Option<Vec<u8>>,
    peer_cert_present: bool,
    _cert_binding: Option<Arc<SchannelBinding>>,
}

unsafe impl Send for TlsSession {}

impl TlsSession {
    /// クライアント用 SChannel 資格情報を初期化します。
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

    /// 拡張設定付きでクライアント用 SChannel 資格情報を初期化します。
    pub fn new_client_with_config(
        cfg: &TlsClientSessionConfig<'_>,
    ) -> Result<Self, SecurityStatus> {
        let has_custom_roots = cfg.custom_roots.is_some_and(|r| !r.is_empty());
        let trust_store = cfg
            .custom_roots
            .filter(|r| !r.is_empty())
            .map(|r| r.duplicate_store_handle())
            .transpose()
            .map_err(|_| SEC_E_UNTRUSTED_ROOT)?;
        let alpn_sec_buf = build_alpn_sec_buffer(cfg.alpn_wire)?;

        let binding = match cfg.client_cert {
            Some(cert) => Some(cert.acquire_schannel_binding().map_err(|err| {
                let code = err as SecurityStatus;
                if code < 0 { code } else { SEC_E_NO_CREDENTIALS }
            })?),
            None => None,
        };
        let flags = if !cfg.verify_certs {
            SCH_CRED_USE_SUPPLIED_CREDS
                | SCH_CRED_MANUAL_CRED_VALIDATION
                | SCH_CRED_NO_SERVERNAME_CHECK
                | SCH_USE_STRONG_CRYPTO
        } else if has_custom_roots {
            SCH_CRED_USE_SUPPLIED_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO
        } else {
            SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_AUTO_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO
        };
        let cred = acquire_schannel_credentials(
            SECPKG_CRED_OUTBOUND,
            binding.as_ref().map(|b| b.cert_ptr),
            cfg.enabled_protocols,
            flags,
        )?;

        Ok(Self {
            role: TlsRole::Client,
            verify_certs: cfg.verify_certs,
            client_auth: PalClientAuth::None,
            cred,
            context: SecHandle::invalid(),
            stream_sizes: SecPkgContext_StreamSizes::default(),
            trust_store,
            alpn_sec_buf,
            negotiated_alpn: None,
            peer_cert_present: false,
            _cert_binding: binding,
        })
    }

    /// サーバー用 SChannel 資格情報を初期化します。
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

    /// 拡張設定付きでサーバー用 SChannel 資格情報を初期化します。
    pub fn new_server_with_config(
        cfg: &TlsServerSessionConfig<'_>,
    ) -> Result<Self, SecurityStatus> {
        let binding = cfg.cert.acquire_schannel_binding().map_err(|err| {
            let code = err as SecurityStatus;
            if code < 0 { code } else { SEC_E_NO_CREDENTIALS }
        })?;
        let trust_store = cfg
            .client_cas
            .filter(|r| !r.is_empty())
            .map(|r| r.duplicate_store_handle())
            .transpose()
            .map_err(|_| SEC_E_UNTRUSTED_ROOT)?;
        let alpn_sec_buf = build_alpn_sec_buffer(cfg.alpn_wire)?;

        let flags = if cfg.client_auth == PalClientAuth::None {
            SCH_USE_STRONG_CRYPTO
        } else {
            SCH_CRED_MANUAL_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO
        };
        let cred = acquire_schannel_credentials(
            SECPKG_CRED_INBOUND,
            Some(binding.cert_ptr),
            cfg.enabled_protocols,
            flags,
        )?;

        Ok(Self {
            role: TlsRole::Server,
            verify_certs: cfg.client_auth != PalClientAuth::None,
            client_auth: cfg.client_auth,
            cred,
            context: SecHandle::invalid(),
            stream_sizes: SecPkgContext_StreamSizes::default(),
            trust_store,
            alpn_sec_buf,
            negotiated_alpn: None,
            peer_cert_present: false,
            _cert_binding: Some(binding),
        })
    }

    /// TLS ハンドシェイクを 1 ステップ進めます。
    pub fn step_handshake(
        &mut self,
        target_name: Option<&str>,
        in_data: &[u8],
        out_token: &mut Vec<u8>,
    ) -> Result<HandshakeStep, SecurityStatus> {
        let is_initial = !self.context.is_valid();
        if self.role == TlsRole::Server && in_data.is_empty() {
            return Ok(HandshakeStep::NeedMoreData);
        }
        if !is_initial && in_data.is_empty() {
            return Ok(HandshakeStep::NeedMoreData);
        }

        let target_w = match target_name {
            Some(name) => {
                let trimmed = name
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(name);
                if trimmed.is_empty() {
                    None
                } else {
                    Some(to_wide_null(trimmed).map_err(|_| SEC_E_INVALID_TOKEN)?)
                }
            }
            None => None,
        };
        if self.role == TlsRole::Client && self.verify_certs && target_w.is_none() {
            return Err(SEC_E_WRONG_PRINCIPAL);
        }
        let target_ptr = target_w.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());

        let mut alpn_buf = if is_initial && !self.alpn_sec_buf.is_empty() {
            self.alpn_sec_buf.clone()
        } else {
            Vec::new()
        };
        let mut in_buffers = [empty_sec_buffer(), empty_sec_buffer(), empty_sec_buffer()];
        let in_count: usize = if !in_data.is_empty() {
            if let Some(b0) = in_buffers.get_mut(0) {
                b0.cbBuffer = in_data.len().min(u32::MAX as usize) as u32;
                b0.BufferType = SECBUFFER_TOKEN;
                b0.pvBuffer = in_data.as_ptr() as *mut c_void;
            }
            if !alpn_buf.is_empty() {
                if let Some(b1) = in_buffers.get_mut(1) {
                    b1.cbBuffer = alpn_buf.len().min(u32::MAX as usize) as u32;
                    b1.BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
                    b1.pvBuffer = alpn_buf.as_mut_ptr() as *mut c_void;
                }
                3
            } else {
                2
            }
        } else if !alpn_buf.is_empty() {
            if let Some(b0) = in_buffers.get_mut(0) {
                b0.cbBuffer = alpn_buf.len().min(u32::MAX as usize) as u32;
                b0.BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
                b0.pvBuffer = alpn_buf.as_mut_ptr() as *mut c_void;
            }
            1
        } else {
            0
        };
        let mut in_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: in_count as u32,
            pBuffers: in_buffers.as_mut_ptr(),
        };
        let in_desc_ptr = if in_count == 0 {
            core::ptr::null_mut()
        } else {
            &mut in_desc as *mut SecBufferDesc
        };

        let mut out_buffers = [SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: core::ptr::null_mut(),
        }];
        let mut out_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: out_buffers.as_mut_ptr(),
        };

        let old_ctx_ptr = if is_initial {
            core::ptr::null()
        } else {
            &self.context as *const SecHandle
        };
        let asc_flags = if self.client_auth != PalClientAuth::None {
            ASC_FLAGS | ASC_REQ_MUTUAL_AUTH
        } else {
            ASC_FLAGS
        };

        let mut attrs: u32 = 0;
        let mut expiry: i64 = 0;
        let mut status = match self.role {
            TlsRole::Client => unsafe {
                InitializeSecurityContextW(
                    &self.cred,
                    old_ctx_ptr,
                    target_ptr,
                    ISC_FLAGS,
                    0,
                    SECURITY_NATIVE_DREP,
                    in_desc_ptr,
                    0,
                    &mut self.context,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            },
            TlsRole::Server => unsafe {
                AcceptSecurityContext(
                    &self.cred,
                    old_ctx_ptr,
                    in_desc_ptr,
                    asc_flags,
                    SECURITY_NATIVE_DREP,
                    &mut self.context,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            },
        };
        if self.role == TlsRole::Client && status == SEC_I_INCOMPLETE_CREDENTIALS {
            free_out_sec_buffer(&out_buffers);
            if let Some(b0) = out_buffers.first_mut() {
                *b0 = empty_sec_buffer();
            }
            status = unsafe {
                InitializeSecurityContextW(
                    &self.cred,
                    &self.context,
                    target_ptr,
                    ISC_FLAGS,
                    0,
                    SECURITY_NATIVE_DREP,
                    core::ptr::null_mut(),
                    0,
                    &mut self.context,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            };
        }

        if status == SEC_E_INCOMPLETE_MESSAGE {
            free_out_sec_buffer(&out_buffers);
            return Ok(HandshakeStep::NeedMoreData);
        }

        if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            let comp = unsafe { CompleteAuthToken(&self.context, &mut out_desc) };
            if comp != SEC_E_OK {
                free_out_sec_buffer(&out_buffers);
                return Err(comp);
            }
        }

        drain_out_sec_buffer(&out_buffers, out_token);

        let extra_len = in_buffers
            .get(..in_count)
            .and_then(|slice| slice.iter().find(|b| b.BufferType == SECBUFFER_EXTRA))
            .map_or(0, |b| b.cbBuffer as usize);
        let consumed = if in_data.is_empty() {
            0
        } else {
            in_data.len().saturating_sub(extra_len)
        };

        match status {
            SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => {
                Ok(HandshakeStep::Continue { consumed })
            }
            SEC_E_OK | SEC_I_COMPLETE_NEEDED => {
                self.finalize_handshake(target_w.as_deref())?;
                Ok(HandshakeStep::Complete { consumed })
            }
            err => Err(err),
        }
    }

    fn finalize_handshake(&mut self, target_w: Option<&[u16]>) -> Result<(), SecurityStatus> {
        let mut sizes = SecPkgContext_StreamSizes::default();
        let q_status = unsafe {
            QueryContextAttributesW(
                &self.context,
                SECPKG_ATTR_STREAM_SIZES,
                &mut sizes as *mut SecPkgContext_StreamSizes as *mut c_void,
            )
        };
        if q_status != SEC_E_OK {
            return Err(q_status);
        }
        self.stream_sizes = sizes;

        if self.role == TlsRole::Server && self.client_auth == PalClientAuth::None {
            self.peer_cert_present = false;
        } else {
            let mut remote_ptr: *const c_void = core::ptr::null();
            let q_cert = unsafe {
                QueryContextAttributesW(
                    &self.context,
                    SECPKG_ATTR_REMOTE_CERT_CONTEXT,
                    (&mut remote_ptr as *mut *const c_void).cast(),
                )
            };
            let remote_guard = CertContextGuard(if q_cert == SEC_E_OK {
                remote_ptr
            } else {
                core::ptr::null()
            });
            match self.role {
                TlsRole::Server => {
                    if remote_guard.0.is_null() {
                        if self.client_auth == PalClientAuth::Required {
                            return Err(SEC_E_NO_CREDENTIALS);
                        }
                        self.peer_cert_present = false;
                    } else {
                        verify_client_cert(
                            remote_guard.0,
                            self.trust_store.as_ref().map(|s| s.0),
                        )?;
                        self.peer_cert_present = true;
                    }
                }
                TlsRole::Client => {
                    if self.verify_certs {
                        if remote_guard.0.is_null() {
                            return Err(SEC_E_UNTRUSTED_ROOT);
                        }
                        if let Some(store) = self.trust_store.as_ref() {
                            let host_w = target_w.ok_or(SEC_E_WRONG_PRINCIPAL)?;
                            verify_server_cert_with_roots(remote_guard.0, store.0, host_w)?;
                        }
                        self.peer_cert_present = true;
                    } else {
                        self.peer_cert_present = !remote_guard.0.is_null();
                    }
                }
            }
        }

        let mut app_proto = SecPkgContext_ApplicationProtocol::default();
        let q_alpn = unsafe {
            QueryContextAttributesW(
                &self.context,
                SECPKG_ATTR_APPLICATION_PROTOCOL,
                (&mut app_proto as *mut SecPkgContext_ApplicationProtocol).cast(),
            )
        };
        if q_alpn == SEC_E_OK
            && app_proto.ProtoNegoStatus == PROTO_NEGO_STATUS_SUCCESS
            && app_proto.ProtoNegoExt == PROTO_NEGO_EXT_ALPN
            && app_proto.ProtocolIdSize > 0
            && let Some(proto_slice) = app_proto
                .ProtocolId
                .get(..usize::from(app_proto.ProtocolIdSize))
        {
            self.negotiated_alpn = Some(proto_slice.to_vec());
        }
        Ok(())
    }

    /// 平文を 1 つの TLS レコードへ暗号化し、消費した平文バイト数を返します。
    pub fn encrypt(
        &self,
        plaintext: &[u8],
        out_record: &mut Vec<u8>,
    ) -> Result<usize, SecurityStatus> {
        if plaintext.is_empty() {
            return Ok(0);
        }
        let max_msg = (self.stream_sizes.cbMaximumMessage as usize).max(1);
        let msg_len = plaintext.len().min(max_msg);
        let header_len = self.stream_sizes.cbHeader as usize;
        let trailer_len = self.stream_sizes.cbTrailer as usize;

        let mut work = alloc::vec![0u8; header_len + msg_len + trailer_len];
        let body_end = header_len.saturating_add(msg_len);
        if let (Some(dst), Some(src)) =
            (work.get_mut(header_len..body_end), plaintext.get(..msg_len))
        {
            dst.copy_from_slice(src);
        }

        let base_ptr = work.as_mut_ptr();
        let mut buffers = [
            SecBuffer {
                cbBuffer: header_len as u32,
                BufferType: SECBUFFER_STREAM_HEADER,
                pvBuffer: base_ptr as *mut c_void,
            },
            SecBuffer {
                cbBuffer: msg_len as u32,
                BufferType: SECBUFFER_DATA,
                pvBuffer: unsafe { base_ptr.add(header_len) as *mut c_void },
            },
            SecBuffer {
                cbBuffer: trailer_len as u32,
                BufferType: SECBUFFER_STREAM_TRAILER,
                pvBuffer: unsafe { base_ptr.add(header_len + msg_len) as *mut c_void },
            },
            empty_sec_buffer(),
        ];
        let mut desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 4,
            pBuffers: buffers.as_mut_ptr(),
        };

        let status = unsafe { EncryptMessage(&self.context, 0, &mut desc, 0) };
        if status != SEC_E_OK {
            return Err(status);
        }

        if let Some(out_slice) = buffers.get(..3) {
            let total_len: usize = out_slice.iter().map(|b| b.cbBuffer as usize).sum();
            out_record.reserve(total_len);
            for buf in out_slice {
                if buf.cbBuffer > 0 && !buf.pvBuffer.is_null() {
                    let slice = unsafe {
                        core::slice::from_raw_parts(
                            buf.pvBuffer as *const u8,
                            buf.cbBuffer as usize,
                        )
                    };
                    out_record.extend_from_slice(slice);
                }
            }
        }
        Ok(msg_len)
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

        // DecryptMessage はインプレースで復号するため作業用コピーへ展開する
        let mut work = in_data.to_vec();
        let mut buffers = [
            SecBuffer {
                cbBuffer: work.len().min(u32::MAX as usize) as u32,
                BufferType: SECBUFFER_DATA,
                pvBuffer: work.as_mut_ptr() as *mut c_void,
            },
            empty_sec_buffer(),
            empty_sec_buffer(),
            empty_sec_buffer(),
        ];
        let mut desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 4,
            pBuffers: buffers.as_mut_ptr(),
        };

        let status = unsafe { DecryptMessage(&self.context, &mut desc, 0, core::ptr::null_mut()) };
        if status == SEC_E_INCOMPLETE_MESSAGE {
            return Ok(DecryptStep::NeedMoreData);
        }

        let mut extra_len = 0usize;
        for buf in &buffers {
            if buf.BufferType == SECBUFFER_EXTRA {
                extra_len = buf.cbBuffer as usize;
            }
        }
        let consumed = in_data.len().saturating_sub(extra_len);

        match status {
            SEC_E_OK => {
                for buf in &buffers {
                    if buf.BufferType == SECBUFFER_DATA
                        && buf.cbBuffer > 0
                        && !buf.pvBuffer.is_null()
                    {
                        let slice = unsafe {
                            core::slice::from_raw_parts(
                                buf.pvBuffer as *const u8,
                                buf.cbBuffer as usize,
                            )
                        };
                        out_plaintext.extend_from_slice(slice);
                    }
                }
                Ok(DecryptStep::Data { consumed })
            }
            SEC_I_RENEGOTIATE => Ok(DecryptStep::Renegotiate { consumed }),
            SEC_I_CONTEXT_EXPIRED => Ok(DecryptStep::Closed),
            err => Err(err),
        }
    }

    /// TLS `close_notify` アラートトークンを生成します。
    pub fn build_shutdown_token(&mut self, out_token: &mut Vec<u8>) -> Result<(), SecurityStatus> {
        if !self.context.is_valid() {
            return Ok(());
        }

        let mut shutdown_val: u32 = SCHANNEL_SHUTDOWN;
        let mut ctrl_buf = [SecBuffer {
            cbBuffer: size_of::<u32>() as u32,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: &mut shutdown_val as *mut u32 as *mut c_void,
        }];
        let mut ctrl_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: ctrl_buf.as_mut_ptr(),
        };

        let status = unsafe { ApplyControlToken(&self.context, &mut ctrl_desc) };
        if status != SEC_E_OK {
            return Err(status);
        }

        let mut out_buffers = [SecBuffer {
            cbBuffer: 0,
            BufferType: SECBUFFER_TOKEN,
            pvBuffer: core::ptr::null_mut(),
        }];
        let mut out_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: out_buffers.as_mut_ptr(),
        };
        let mut attrs: u32 = 0;
        let mut expiry: i64 = 0;

        let step_status = match self.role {
            TlsRole::Client => unsafe {
                InitializeSecurityContextW(
                    &self.cred,
                    &self.context,
                    core::ptr::null(),
                    ISC_FLAGS,
                    0,
                    SECURITY_NATIVE_DREP,
                    core::ptr::null_mut(),
                    0,
                    &mut self.context,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            },
            TlsRole::Server => unsafe {
                AcceptSecurityContext(
                    &self.cred,
                    &self.context,
                    core::ptr::null_mut(),
                    ASC_FLAGS,
                    SECURITY_NATIVE_DREP,
                    &mut self.context,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            },
        };

        drain_out_sec_buffer(&out_buffers, out_token);

        if step_status >= 0 {
            Ok(())
        } else {
            Err(step_status)
        }
    }

    /// ネゴシエートされた TLS プロトコルフラグを返します。
    pub fn negotiated_protocol(&self) -> Option<u32> {
        if !self.context.is_valid() {
            return None;
        }
        let mut info = SecPkgContext_ConnectionInfo::default();
        let status = unsafe {
            QueryContextAttributesW(
                &self.context,
                SECPKG_ATTR_CONNECTION_INFO,
                &mut info as *mut SecPkgContext_ConnectionInfo as *mut c_void,
            )
        };
        if status == SEC_E_OK {
            Some(info.dwProtocol)
        } else {
            None
        }
    }

    /// ネゴシエートされた ALPN プロトコル識別子を返します。
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    /// ピア証明書が提示され検証済みかどうかを返します。
    pub const fn peer_certificate_present(&self) -> bool {
        self.peer_cert_present
    }
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        if self.context.is_valid() {
            unsafe { DeleteSecurityContext(&mut self.context) };
            self.context = SecHandle::invalid();
        }
        if self.cred.is_valid() {
            unsafe { FreeCredentialsHandle(&mut self.cred) };
            self.cred = SecHandle::invalid();
        }
        self.trust_store = None;
        self._cert_binding = None;
    }
}
