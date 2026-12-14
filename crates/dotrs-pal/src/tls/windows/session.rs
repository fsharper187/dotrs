use super::cert::SchannelBinding;
use super::{
    ASC_FLAGS, AcceptSecurityContext, AcquireCredentialsHandleW, ApplyControlToken,
    CertificateContext, CompleteAuthToken, DecryptMessage, DeleteSecurityContext, EncryptMessage,
    FreeContextBuffer, FreeCredentialsHandle, ISC_FLAGS, InitializeSecurityContextW,
    QueryContextAttributesW, SCH_CRED_AUTO_CRED_VALIDATION, SCH_CRED_MANUAL_CRED_VALIDATION,
    SCH_CRED_NO_DEFAULT_CREDS, SCH_CRED_NO_SERVERNAME_CHECK, SCH_USE_STRONG_CRYPTO, SCHANNEL_CRED,
    SCHANNEL_CRED_VERSION, SCHANNEL_SHUTDOWN, SEC_E_NO_CREDENTIALS, SECBUFFER_DATA,
    SECBUFFER_EMPTY, SECBUFFER_EXTRA, SECBUFFER_STREAM_HEADER, SECBUFFER_STREAM_TRAILER,
    SECBUFFER_TOKEN, SECBUFFER_VERSION, SECPKG_ATTR_CONNECTION_INFO, SECPKG_ATTR_STREAM_SIZES,
    SECPKG_CRED_INBOUND, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
    SecHandle, SecPkgContext_ConnectionInfo, SecPkgContext_StreamSizes, UNISP_NAME_W, to_wide_null,
};
use crate::tls::{
    DecryptStep, HandshakeStep, SEC_E_INCOMPLETE_MESSAGE, SEC_E_INVALID_TOKEN, SEC_E_OK,
    SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTEXT_EXPIRED,
    SEC_I_CONTINUE_NEEDED, SEC_I_RENEGOTIATE, SecurityStatus, TlsRole,
};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::mem::size_of;

/// OS 標準 TLS（Windows SChannel）暗号化セッションのステートマシン（I/O 非依存）
pub struct TlsSession {
    role: TlsRole,
    cred: SecHandle,
    context: SecHandle,
    stream_sizes: SecPkgContext_StreamSizes,
    _cert_binding: Option<Arc<SchannelBinding>>,
}

unsafe impl Send for TlsSession {}

impl TlsSession {
    /// クライアント用 SChannel 資格情報を初期化します。
    pub fn new_client(verify_certs: bool, enabled_protocols: u32) -> Result<Self, SecurityStatus> {
        let flags = if verify_certs {
            SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_AUTO_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO
        } else {
            SCH_CRED_NO_DEFAULT_CREDS
                | SCH_CRED_MANUAL_CRED_VALIDATION
                | SCH_CRED_NO_SERVERNAME_CHECK
                | SCH_USE_STRONG_CRYPTO
        };

        let mut cred_data = SCHANNEL_CRED {
            dwVersion: SCHANNEL_CRED_VERSION,
            cCreds: 0,
            paCred: core::ptr::null(),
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
                SECPKG_CRED_OUTBOUND,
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

        Ok(Self {
            role: TlsRole::Client,
            cred,
            context: SecHandle::invalid(),
            stream_sizes: SecPkgContext_StreamSizes::default(),
            _cert_binding: None,
        })
    }

    /// サーバー用 SChannel 資格情報を初期化します。
    pub fn new_server(
        cert: &CertificateContext,
        enabled_protocols: u32,
    ) -> Result<Self, SecurityStatus> {
        let binding = cert.acquire_schannel_binding().map_err(|err| {
            let code = err as SecurityStatus;
            if code < 0 {
                code
            } else {
                SEC_E_NO_CREDENTIALS
            }
        })?;
        let cert_ptr = binding.cert_ptr;
        let mut cred_data = SCHANNEL_CRED {
            dwVersion: SCHANNEL_CRED_VERSION,
            cCreds: 1,
            paCred: &cert_ptr as *const *const c_void,
            hRootStore: core::ptr::null_mut(),
            cMappers: 0,
            aphMappers: core::ptr::null_mut(),
            cSupportedAlgs: 0,
            palgSupportedAlgs: core::ptr::null_mut(),
            grbitEnabledProtocols: enabled_protocols,
            dwMinimumCipherStrength: 0,
            dwMaximumCipherStrength: 0,
            dwSessionLifespan: 0,
            dwFlags: SCH_USE_STRONG_CRYPTO,
            dwCredFormat: 0,
        };

        let mut cred = SecHandle::invalid();
        let mut expiry: i64 = 0;
        let status = unsafe {
            AcquireCredentialsHandleW(
                core::ptr::null(),
                UNISP_NAME_W.as_ptr(),
                SECPKG_CRED_INBOUND,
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

        Ok(Self {
            role: TlsRole::Server,
            cred,
            context: SecHandle::invalid(),
            stream_sizes: SecPkgContext_StreamSizes::default(),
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
            Some(name) if !name.is_empty() => {
                Some(to_wide_null(name).map_err(|_| SEC_E_INVALID_TOKEN)?)
            }
            _ => None,
        };
        let target_ptr = target_w.as_ref().map_or(core::ptr::null(), |w| w.as_ptr());

        let mut in_buffers = [
            SecBuffer {
                cbBuffer: in_data.len().min(u32::MAX as usize) as u32,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: if in_data.is_empty() {
                    core::ptr::null_mut()
                } else {
                    in_data.as_ptr() as *mut c_void
                },
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: core::ptr::null_mut(),
            },
        ];
        let mut in_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 2,
            pBuffers: in_buffers.as_mut_ptr(),
        };
        let in_desc_ptr = if in_data.is_empty() {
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

        let mut attrs: u32 = 0;
        let mut expiry: i64 = 0;
        let status = match self.role {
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
                    ASC_FLAGS,
                    SECURITY_NATIVE_DREP,
                    &mut self.context,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            },
        };

        if status == SEC_E_INCOMPLETE_MESSAGE {
            if let Some(out_buf) = out_buffers.first()
                && !out_buf.pvBuffer.is_null()
            {
                unsafe {
                    FreeContextBuffer(out_buf.pvBuffer);
                }
            }
            return Ok(HandshakeStep::NeedMoreData);
        }

        if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            let comp = unsafe { CompleteAuthToken(&self.context, &mut out_desc) };
            if comp != SEC_E_OK {
                if let Some(out_buf) = out_buffers.first()
                    && !out_buf.pvBuffer.is_null()
                {
                    unsafe {
                        FreeContextBuffer(out_buf.pvBuffer);
                    }
                }
                return Err(comp);
            }
        }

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
            unsafe {
                FreeContextBuffer(out_buf.pvBuffer);
            }
        }

        let consumed = if in_data.is_empty() {
            0
        } else if let Some(extra) = in_buffers.get(1)
            && extra.BufferType == SECBUFFER_EXTRA
        {
            in_data.len().saturating_sub(extra.cbBuffer as usize)
        } else {
            in_data.len()
        };

        match status {
            SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => {
                Ok(HandshakeStep::Continue { consumed })
            }
            SEC_E_OK | SEC_I_COMPLETE_NEEDED => {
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
                Ok(HandshakeStep::Complete { consumed })
            }
            err => Err(err),
        }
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
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: core::ptr::null_mut(),
            },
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
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: core::ptr::null_mut(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: core::ptr::null_mut(),
            },
            SecBuffer {
                cbBuffer: 0,
                BufferType: SECBUFFER_EMPTY,
                pvBuffer: core::ptr::null_mut(),
            },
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
            unsafe {
                FreeContextBuffer(out_buf.pvBuffer);
            }
        }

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
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        if self.context.is_valid() {
            unsafe {
                DeleteSecurityContext(&mut self.context);
            }
            self.context = SecHandle::invalid();
        }
        if self.cred.is_valid() {
            unsafe {
                FreeCredentialsHandle(&mut self.cred);
            }
            self.cred = SecHandle::invalid();
        }
        self._cert_binding = None;
    }
}
