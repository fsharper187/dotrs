pub type SecurityStatus = i32;

pub const SEC_E_OK: SecurityStatus = 0;
pub const SEC_I_CONTINUE_NEEDED: SecurityStatus = 0x0009_0312;
pub const SEC_I_COMPLETE_NEEDED: SecurityStatus = 0x0009_0313;
pub const SEC_I_COMPLETE_AND_CONTINUE: SecurityStatus = 0x0009_0314;
pub const SEC_I_CONTEXT_EXPIRED: SecurityStatus = 0x0009_0317;
pub const SEC_I_RENEGOTIATE: SecurityStatus = 0x0009_0321;

pub const SEC_E_INVALID_TOKEN: SecurityStatus = 0x8009_0308u32 as i32;
pub const SEC_E_MESSAGE_ALTERED: SecurityStatus = 0x8009_030Fu32 as i32;
pub const SEC_E_OUT_OF_SEQUENCE: SecurityStatus = 0x8009_0310u32 as i32;
pub const SEC_E_INCOMPLETE_MESSAGE: SecurityStatus = 0x8009_0318u32 as i32;
pub const SEC_E_ISSUING_CA_UNTRUSTED: SecurityStatus = 0x8009_0319u32 as i32;
pub const SEC_E_WRONG_PRINCIPAL: SecurityStatus = 0x8009_0322u32 as i32;
pub const SEC_E_UNTRUSTED_ROOT: SecurityStatus = 0x8009_0325u32 as i32;
pub const SEC_E_CERT_UNKNOWN: SecurityStatus = 0x8009_0327u32 as i32;
pub const SEC_E_CERT_EXPIRED: SecurityStatus = 0x8009_0328u32 as i32;
pub const SEC_E_ALGORITHM_MISMATCH: SecurityStatus = 0x8009_0331u32 as i32;

pub const SP_PROT_TLS1_2_SERVER: u32 = 0x0000_0400;
pub const SP_PROT_TLS1_2_CLIENT: u32 = 0x0000_0800;
pub const SP_PROT_TLS1_3_SERVER: u32 = 0x0000_1000;
pub const SP_PROT_TLS1_3_CLIENT: u32 = 0x0000_2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsRole {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeStep {
    NeedMoreData,
    Continue { consumed: usize },
    Complete { consumed: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptStep {
    NeedMoreData,
    Data { consumed: usize },
    Renegotiate { consumed: usize },
    Closed,
}

#[cfg(target_os = "windows")]
mod windows {
    use super::{
        DecryptStep, HandshakeStep, SEC_E_INCOMPLETE_MESSAGE, SEC_E_INVALID_TOKEN, SEC_E_OK,
        SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTEXT_EXPIRED,
        SEC_I_CONTINUE_NEEDED, SEC_I_RENEGOTIATE, SecurityStatus, TlsRole,
    };
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::mem::size_of;

    const SECBUFFER_VERSION: u32 = 0;
    const SECBUFFER_EMPTY: u32 = 0;
    const SECBUFFER_DATA: u32 = 1;
    const SECBUFFER_TOKEN: u32 = 2;
    const SECBUFFER_EXTRA: u32 = 5;
    const SECBUFFER_STREAM_TRAILER: u32 = 6;
    const SECBUFFER_STREAM_HEADER: u32 = 7;

    const SECPKG_CRED_INBOUND: u32 = 0x0000_0001;
    const SECPKG_CRED_OUTBOUND: u32 = 0x0000_0002;
    const SECURITY_NATIVE_DREP: u32 = 0x0000_0010;

    const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
    const SECPKG_ATTR_CONNECTION_INFO: u32 = 90;

    const ISC_REQ_REPLAY_DETECT: u32 = 0x0000_0004;
    const ISC_REQ_SEQUENCE_DETECT: u32 = 0x0000_0008;
    const ISC_REQ_CONFIDENTIALITY: u32 = 0x0000_0010;
    const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
    const ISC_REQ_STREAM: u32 = 0x0000_8000;

    const ISC_FLAGS: u32 = ISC_REQ_SEQUENCE_DETECT
        | ISC_REQ_REPLAY_DETECT
        | ISC_REQ_CONFIDENTIALITY
        | ISC_REQ_ALLOCATE_MEMORY
        | ISC_REQ_STREAM;

    const ASC_REQ_REPLAY_DETECT: u32 = 0x0000_0004;
    const ASC_REQ_SEQUENCE_DETECT: u32 = 0x0000_0008;
    const ASC_REQ_CONFIDENTIALITY: u32 = 0x0000_0010;
    const ASC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
    const ASC_REQ_STREAM: u32 = 0x0000_8000;

    const ASC_FLAGS: u32 = ASC_REQ_SEQUENCE_DETECT
        | ASC_REQ_REPLAY_DETECT
        | ASC_REQ_CONFIDENTIALITY
        | ASC_REQ_ALLOCATE_MEMORY
        | ASC_REQ_STREAM;

    const SCHANNEL_CRED_VERSION: u32 = 4;
    const SCH_CRED_NO_SERVERNAME_CHECK: u32 = 0x0000_0004;
    const SCH_CRED_MANUAL_CRED_VALIDATION: u32 = 0x0000_0008;
    const SCH_CRED_NO_DEFAULT_CREDS: u32 = 0x0000_0010;
    const SCH_CRED_AUTO_CRED_VALIDATION: u32 = 0x0000_0020;
    const SCH_USE_STRONG_CRYPTO: u32 = 0x0040_0000;

    const SCHANNEL_SHUTDOWN: u32 = 1;

    const X509_ASN_ENCODING: u32 = 0x0000_0001;
    const CERT_X500_NAME_STR: u32 = 3;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    // Microsoft Unified Security Protocol Provider (UTF-16 NULL終端)
    const UNISP_NAME_W: &[u16] = &[
        0x004D, 0x0069, 0x0063, 0x0072, 0x006F, 0x0073, 0x006F, 0x0066, 0x0074, 0x0020, 0x0055,
        0x006E, 0x0069, 0x0066, 0x0069, 0x0065, 0x0064, 0x0020, 0x0053, 0x0065, 0x0063, 0x0075,
        0x0072, 0x0069, 0x0074, 0x0079, 0x0020, 0x0050, 0x0072, 0x006F, 0x0074, 0x006F, 0x0063,
        0x006F, 0x006C, 0x0020, 0x0050, 0x0072, 0x006F, 0x0076, 0x0069, 0x0064, 0x0065, 0x0072,
        0x0000,
    ];

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SecHandle {
        dwLower: usize,
        dwUpper: usize,
    }

    impl SecHandle {
        const fn invalid() -> Self {
            Self {
                dwLower: usize::MAX,
                dwUpper: usize::MAX,
            }
        }

        const fn is_valid(&self) -> bool {
            self.dwLower != usize::MAX || self.dwUpper != usize::MAX
        }
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct SecBuffer {
        cbBuffer: u32,
        BufferType: u32,
        pvBuffer: *mut c_void,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct SecBufferDesc {
        ulVersion: u32,
        cBuffers: u32,
        pBuffers: *mut SecBuffer,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct SCHANNEL_CRED {
        dwVersion: u32,
        cCreds: u32,
        paCred: *const *const c_void,
        hRootStore: *mut c_void,
        cMappers: u32,
        aphMappers: *mut *mut c_void,
        cSupportedAlgs: u32,
        palgSupportedAlgs: *mut u32,
        grbitEnabledProtocols: u32,
        dwMinimumCipherStrength: u32,
        dwMaximumCipherStrength: u32,
        dwSessionLifespan: u32,
        dwFlags: u32,
        dwCredFormat: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    #[allow(dead_code)]
    struct SecPkgContext_StreamSizes {
        cbHeader: u32,
        cbTrailer: u32,
        cbMaximumMessage: u32,
        cBuffers: u32,
        cbBlockSize: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    #[allow(dead_code)]
    struct SecPkgContext_ConnectionInfo {
        dwProtocol: u32,
        aiCipher: u32,
        dwCipherStrength: u32,
        aiHash: u32,
        dwHashStrength: u32,
        aiExch: u32,
        dwExchStrength: u32,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct CRYPTOAPI_BLOB {
        cbData: u32,
        pbData: *mut u8,
    }

    #[link(name = "secur32")]
    unsafe extern "system" {
        fn AcquireCredentialsHandleW(
            pszPrincipal: *const u16,
            pszPackage: *const u16,
            fCredentialUse: u32,
            pvLogonId: *mut c_void,
            pAuthData: *mut c_void,
            pGetKeyFn: *mut c_void,
            pvGetKeyArgument: *mut c_void,
            phCredential: *mut SecHandle,
            ptsExpiry: *mut i64,
        ) -> SecurityStatus;

        fn FreeCredentialsHandle(phCredential: *mut SecHandle) -> SecurityStatus;

        fn InitializeSecurityContextW(
            phCredential: *const SecHandle,
            phContext: *const SecHandle,
            pszTargetName: *const u16,
            fContextReq: u32,
            Reserved1: u32,
            TargetDataRep: u32,
            pInput: *mut SecBufferDesc,
            Reserved2: u32,
            phNewContext: *mut SecHandle,
            pOutput: *mut SecBufferDesc,
            pfContextAttr: *mut u32,
            ptsExpiry: *mut i64,
        ) -> SecurityStatus;

        fn AcceptSecurityContext(
            phCredential: *const SecHandle,
            phContext: *const SecHandle,
            pInput: *mut SecBufferDesc,
            fContextReq: u32,
            TargetDataRep: u32,
            phNewContext: *mut SecHandle,
            pOutput: *mut SecBufferDesc,
            pfContextAttr: *mut u32,
            ptsExpiry: *mut i64,
        ) -> SecurityStatus;

        fn CompleteAuthToken(
            phContext: *const SecHandle,
            pToken: *mut SecBufferDesc,
        ) -> SecurityStatus;

        fn DeleteSecurityContext(phContext: *mut SecHandle) -> SecurityStatus;
        fn FreeContextBuffer(pvContextBuffer: *mut c_void) -> SecurityStatus;

        fn QueryContextAttributesW(
            phContext: *const SecHandle,
            ulAttribute: u32,
            pBuffer: *mut c_void,
        ) -> SecurityStatus;

        fn ApplyControlToken(
            phContext: *const SecHandle,
            pInput: *mut SecBufferDesc,
        ) -> SecurityStatus;

        fn EncryptMessage(
            phContext: *const SecHandle,
            fQOP: u32,
            pMessage: *mut SecBufferDesc,
            MessageSeqNo: u32,
        ) -> SecurityStatus;

        fn DecryptMessage(
            phContext: *const SecHandle,
            pMessage: *mut SecBufferDesc,
            MessageSeqNo: u32,
            pfQOP: *mut u32,
        ) -> SecurityStatus;
    }

    #[link(name = "crypt32")]
    unsafe extern "system" {
        fn CertStrToNameW(
            dwCertEncodingType: u32,
            pszX500: *const u16,
            dwStrType: u32,
            pvReserved: *mut c_void,
            pbEncoded: *mut u8,
            pcbEncoded: *mut u32,
            ppszError: *mut *const u16,
        ) -> i32;

        fn CertCreateSelfSignCertificate(
            hCryptProvOrNCryptKey: usize,
            pSubjectIssuerBlob: *const CRYPTOAPI_BLOB,
            dwFlags: u32,
            pKeyProvInfo: *const c_void,
            pSignatureAlgorithm: *const c_void,
            pStartTime: *const c_void,
            pEndTime: *const c_void,
            pExtensions: *const c_void,
        ) -> *const c_void;

        fn CertFreeCertificateContext(pCertContext: *const c_void) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLastError() -> u32;
    }

    fn to_wide_null(s: &str) -> Result<Vec<u16>, u32> {
        if s.as_bytes().contains(&0) {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let mut wide: Vec<u16> = s.encode_utf16().collect();
        wide.push(0);
        Ok(wide)
    }

    /// テストやローカルサーバー用の自己署名証明書（Drop で自動解放）
    pub struct CertificateContext {
        ptr: *const c_void,
    }

    unsafe impl Send for CertificateContext {}
    unsafe impl Sync for CertificateContext {}

    impl CertificateContext {
        /// X.500 識別名（例: `"CN=localhost"`）から自己署名証明書を生成します。
        pub fn create_self_signed(subject_x500: &str) -> Result<Self, u32> {
            let subject_w = to_wide_null(subject_x500)?;
            let mut encoded_len: u32 = 0;
            let ok1 = unsafe {
                CertStrToNameW(
                    X509_ASN_ENCODING,
                    subject_w.as_ptr(),
                    CERT_X500_NAME_STR,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    &mut encoded_len,
                    core::ptr::null_mut(),
                )
            };
            if ok1 == 0 || encoded_len == 0 {
                return Err(unsafe { GetLastError() });
            }

            let mut encoded = alloc::vec![0u8; encoded_len as usize];
            let ok2 = unsafe {
                CertStrToNameW(
                    X509_ASN_ENCODING,
                    subject_w.as_ptr(),
                    CERT_X500_NAME_STR,
                    core::ptr::null_mut(),
                    encoded.as_mut_ptr(),
                    &mut encoded_len,
                    core::ptr::null_mut(),
                )
            };
            if ok2 == 0 {
                return Err(unsafe { GetLastError() });
            }

            let blob = CRYPTOAPI_BLOB {
                cbData: encoded_len,
                pbData: encoded.as_mut_ptr(),
            };
            let cert = unsafe {
                CertCreateSelfSignCertificate(
                    0,
                    &blob,
                    0,
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null(),
                )
            };
            if cert.is_null() {
                Err(unsafe { GetLastError() })
            } else {
                Ok(Self { ptr: cert })
            }
        }
    }

    impl Drop for CertificateContext {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    CertFreeCertificateContext(self.ptr);
                }
                self.ptr = core::ptr::null();
            }
        }
    }

    /// OS 標準 TLS（Windows SChannel）暗号化セッションのステートマシン（I/O 非依存）
    pub struct TlsSession {
        role: TlsRole,
        cred: SecHandle,
        context: SecHandle,
        stream_sizes: SecPkgContext_StreamSizes,
    }

    unsafe impl Send for TlsSession {}

    impl TlsSession {
        /// クライアント用 SChannel 資格情報を初期化します。
        pub fn new_client(
            verify_certs: bool,
            enabled_protocols: u32,
        ) -> Result<Self, SecurityStatus> {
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
            })
        }

        /// サーバー用 SChannel 資格情報を初期化します。
        pub fn new_server(
            cert: &CertificateContext,
            enabled_protocols: u32,
        ) -> Result<Self, SecurityStatus> {
            let cert_ptr = cert.ptr;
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
                if !out_buffers[0].pvBuffer.is_null() {
                    unsafe {
                        FreeContextBuffer(out_buffers[0].pvBuffer);
                    }
                }
                return Ok(HandshakeStep::NeedMoreData);
            }

            if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
                let comp = unsafe { CompleteAuthToken(&self.context, &mut out_desc) };
                if comp != SEC_E_OK {
                    if !out_buffers[0].pvBuffer.is_null() {
                        unsafe {
                            FreeContextBuffer(out_buffers[0].pvBuffer);
                        }
                    }
                    return Err(comp);
                }
            }

            if !out_buffers[0].pvBuffer.is_null() {
                if out_buffers[0].cbBuffer > 0 {
                    let slice = unsafe {
                        core::slice::from_raw_parts(
                            out_buffers[0].pvBuffer as *const u8,
                            out_buffers[0].cbBuffer as usize,
                        )
                    };
                    out_token.extend_from_slice(slice);
                }
                unsafe {
                    FreeContextBuffer(out_buffers[0].pvBuffer);
                }
            }

            let consumed = if in_data.is_empty() {
                0
            } else if in_buffers[1].BufferType == SECBUFFER_EXTRA {
                in_data
                    .len()
                    .saturating_sub(in_buffers[1].cbBuffer as usize)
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
            work[header_len..header_len + msg_len].copy_from_slice(&plaintext[..msg_len]);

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

            let total_len =
                (buffers[0].cbBuffer + buffers[1].cbBuffer + buffers[2].cbBuffer) as usize;
            out_record.reserve(total_len);
            for buf in &buffers[..3] {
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

            let status =
                unsafe { DecryptMessage(&self.context, &mut desc, 0, core::ptr::null_mut()) };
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
        pub fn build_shutdown_token(
            &mut self,
            out_token: &mut Vec<u8>,
        ) -> Result<(), SecurityStatus> {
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

            if !out_buffers[0].pvBuffer.is_null() {
                if out_buffers[0].cbBuffer > 0 {
                    let slice = unsafe {
                        core::slice::from_raw_parts(
                            out_buffers[0].pvBuffer as *const u8,
                            out_buffers[0].cbBuffer as usize,
                        )
                    };
                    out_token.extend_from_slice(slice);
                }
                unsafe {
                    FreeContextBuffer(out_buffers[0].pvBuffer);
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
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        DecryptStep, HandshakeStep, SEC_E_ALGORITHM_MISMATCH, SEC_E_CERT_EXPIRED,
        SEC_E_CERT_UNKNOWN, SEC_E_INVALID_TOKEN, SEC_E_ISSUING_CA_UNTRUSTED, SEC_E_UNTRUSTED_ROOT,
        SEC_E_WRONG_PRINCIPAL, SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_2_SERVER, SP_PROT_TLS1_3_CLIENT,
        SP_PROT_TLS1_3_SERVER, SecurityStatus, TlsRole,
    };
    use alloc::vec::Vec;
    use core::cell::UnsafeCell;
    use core::ffi::{c_char, c_int, c_long, c_void};
    use core::net::IpAddr;

    const EIO: u32 = 5;
    const EINVAL: u32 = 22;

    const EVP_PKEY_EC: c_int = 408;
    const NID_X9_62_PRIME256V1: c_int = 415;
    const X509_VERSION_3: c_long = 2;
    const MBSTRING_UTF8: c_int = 0x1000;
    const MBSTRING_ASC: c_int = 0x1001;
    const NID_SUBJECT_ALT_NAME: c_int = 85;
    const CERT_NOT_BEFORE_OFFSET_SECS: c_long = -60;
    const CERT_NOT_AFTER_OFFSET_SECS: c_long = 86_400;

    const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
    const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
    const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
    const SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124;
    const TLS1_2_VERSION: c_long = 0x0303;
    const TLS1_3_VERSION: c_long = 0x0304;
    const SSL_VERIFY_NONE: c_int = 0x00;
    const SSL_VERIFY_PEER: c_int = 0x01;

    const SSL_ERROR_WANT_READ: c_int = 2;
    const SSL_ERROR_WANT_WRITE: c_int = 3;
    const SSL_ERROR_ZERO_RETURN: c_int = 6;

    const X509_V_OK: c_long = 0;
    const X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: c_long = 2;
    const X509_V_ERR_CERT_NOT_YET_VALID: c_long = 9;
    const X509_V_ERR_CERT_HAS_EXPIRED: c_long = 10;
    const X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: c_long = 18;
    const X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN: c_long = 19;
    const X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: c_long = 20;
    const X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: c_long = 21;
    const X509_V_ERR_CERT_UNTRUSTED: c_long = 27;
    const X509_V_ERR_HOSTNAME_MISMATCH: c_long = 62;
    const X509_V_ERR_IP_ADDRESS_MISMATCH: c_long = 64;

    const MAX_TLS_PLAINTEXT: usize = 16_384;
    const MAX_TLS_RECORD_PAYLOAD: usize = 18_432;

    #[repr(C)]
    struct EvpPkey {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct EvpPkeyCtx {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct EvpMd {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct X509 {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct X509Name {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct X509Extension {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct Asn1Integer {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct Asn1Time {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct SslMethod {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct SslCtx {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct Ssl {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct Bio {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct BioMethod {
        _private: [u8; 0],
    }

    #[repr(C)]
    struct X509VerifyParam {
        _private: [u8; 0],
    }

    type VerifyCallback = Option<unsafe extern "C" fn(c_int, *mut c_void) -> c_int>;

    mod ffi {
        use super::{
            Asn1Integer, Asn1Time, Bio, BioMethod, EvpMd, EvpPkey, EvpPkeyCtx, Ssl, SslCtx,
            SslMethod, VerifyCallback, X509, X509Extension, X509Name, X509VerifyParam,
        };
        use core::ffi::{c_char, c_int, c_long, c_uchar, c_void};

        #[link(name = "ssl")]
        #[link(name = "crypto")]
        unsafe extern "C" {
            pub fn ERR_clear_error();

            pub fn EVP_PKEY_CTX_new_id(id: c_int, e: *mut c_void) -> *mut EvpPkeyCtx;
            pub fn EVP_PKEY_CTX_free(ctx: *mut EvpPkeyCtx);
            pub fn EVP_PKEY_keygen_init(ctx: *mut EvpPkeyCtx) -> c_int;
            pub fn EVP_PKEY_CTX_set_ec_paramgen_curve_nid(
                ctx: *mut EvpPkeyCtx,
                nid: c_int,
            ) -> c_int;
            pub fn EVP_PKEY_keygen(ctx: *mut EvpPkeyCtx, ppkey: *mut *mut EvpPkey) -> c_int;
            pub fn EVP_PKEY_free(pkey: *mut EvpPkey);
            pub fn EVP_sha256() -> *const EvpMd;

            pub fn X509_new() -> *mut X509;
            pub fn X509_free(x: *mut X509);
            pub fn X509_set_version(x: *mut X509, version: c_long) -> c_int;
            pub fn X509_get_serialNumber(x: *mut X509) -> *mut Asn1Integer;
            pub fn ASN1_INTEGER_set_int64(a: *mut Asn1Integer, r: i64) -> c_int;
            pub fn X509_getm_notBefore(x: *const X509) -> *mut Asn1Time;
            pub fn X509_getm_notAfter(x: *const X509) -> *mut Asn1Time;
            pub fn X509_gmtime_adj(s: *mut Asn1Time, adj: c_long) -> *mut Asn1Time;
            pub fn X509_get_subject_name(a: *const X509) -> *mut X509Name;
            pub fn X509_NAME_add_entry_by_txt(
                name: *mut X509Name,
                field: *const c_char,
                type_: c_int,
                bytes: *const c_uchar,
                len: c_int,
                loc: c_int,
                set: c_int,
            ) -> c_int;
            pub fn X509_set_issuer_name(x: *mut X509, name: *mut X509Name) -> c_int;
            pub fn X509_set_pubkey(x: *mut X509, pkey: *mut EvpPkey) -> c_int;
            pub fn X509V3_EXT_conf_nid(
                conf: *mut c_void,
                ctx: *mut c_void,
                ext_nid: c_int,
                value: *const c_char,
            ) -> *mut X509Extension;
            pub fn X509_add_ext(x: *mut X509, ex: *mut X509Extension, loc: c_int) -> c_int;
            pub fn X509_EXTENSION_free(ex: *mut X509Extension);
            pub fn X509_sign(x: *mut X509, pkey: *mut EvpPkey, md: *const EvpMd) -> c_int;

            pub fn TLS_client_method() -> *const SslMethod;
            pub fn TLS_server_method() -> *const SslMethod;
            pub fn SSL_CTX_new(meth: *const SslMethod) -> *mut SslCtx;
            pub fn SSL_CTX_free(ctx: *mut SslCtx);
            pub fn SSL_CTX_ctrl(
                ctx: *mut SslCtx,
                cmd: c_int,
                larg: c_long,
                parg: *mut c_void,
            ) -> c_long;
            pub fn SSL_CTX_set_default_verify_paths(ctx: *mut SslCtx) -> c_int;
            pub fn SSL_CTX_set_verify(ctx: *mut SslCtx, mode: c_int, callback: VerifyCallback);
            pub fn SSL_CTX_use_certificate(ctx: *mut SslCtx, x: *mut X509) -> c_int;
            pub fn SSL_CTX_use_PrivateKey(ctx: *mut SslCtx, pkey: *mut EvpPkey) -> c_int;
            pub fn SSL_CTX_check_private_key(ctx: *const SslCtx) -> c_int;

            pub fn BIO_s_mem() -> *const BioMethod;
            pub fn BIO_new(type_: *const BioMethod) -> *mut Bio;
            pub fn BIO_free(a: *mut Bio) -> c_int;
            pub fn BIO_read(b: *mut Bio, data: *mut c_void, dlen: c_int) -> c_int;
            pub fn BIO_write(b: *mut Bio, data: *const c_void, dlen: c_int) -> c_int;

            pub fn SSL_new(ctx: *mut SslCtx) -> *mut Ssl;
            pub fn SSL_free(ssl: *mut Ssl);
            pub fn SSL_set_bio(s: *mut Ssl, rbio: *mut Bio, wbio: *mut Bio);
            pub fn SSL_set_connect_state(s: *mut Ssl);
            pub fn SSL_set_accept_state(s: *mut Ssl);
            pub fn SSL_ctrl(ssl: *mut Ssl, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
            pub fn SSL_do_handshake(s: *mut Ssl) -> c_int;
            pub fn SSL_read(ssl: *mut Ssl, buf: *mut c_void, num: c_int) -> c_int;
            pub fn SSL_write(ssl: *mut Ssl, buf: *const c_void, num: c_int) -> c_int;
            pub fn SSL_shutdown(s: *mut Ssl) -> c_int;
            pub fn SSL_get_error(s: *const Ssl, ret_code: c_int) -> c_int;
            pub fn SSL_version(ssl: *const Ssl) -> c_int;
            pub fn SSL_get_verify_result(ssl: *const Ssl) -> c_long;
            pub fn SSL_get0_param(ssl: *mut Ssl) -> *mut X509VerifyParam;
            pub fn SSL_set1_host(s: *mut Ssl, hostname: *const c_char) -> c_int;
            pub fn X509_VERIFY_PARAM_set1_ip_asc(
                param: *mut X509VerifyParam,
                ipasc: *const c_char,
            ) -> c_int;
        }
    }

    fn clear_openssl_errors() {
        unsafe {
            ffi::ERR_clear_error();
        }
    }

    struct PkeyCtxGuard(*mut EvpPkeyCtx);

    impl Drop for PkeyCtxGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ffi::EVP_PKEY_CTX_free(self.0);
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    struct PkeyGuard(*mut EvpPkey);

    impl PkeyGuard {
        fn into_raw(mut self) -> *mut EvpPkey {
            let ptr = self.0;
            self.0 = core::ptr::null_mut();
            ptr
        }
    }

    impl Drop for PkeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ffi::EVP_PKEY_free(self.0);
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    struct X509ExtGuard(*mut X509Extension);

    impl Drop for X509ExtGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    ffi::X509_EXTENSION_free(self.0);
                }
                self.0 = core::ptr::null_mut();
            }
        }
    }

    fn extract_cn(subject_x500: &str) -> Result<&str, u32> {
        if subject_x500.as_bytes().contains(&0) {
            return Err(EINVAL);
        }
        for part in subject_x500.split([',', ';']) {
            if let Some((key, val)) = part.split_once('=')
                && key.trim().eq_ignore_ascii_case("CN")
            {
                let cn = val.trim();
                if cn.is_empty() {
                    return Err(EINVAL);
                }
                return Ok(cn);
            }
        }
        Err(EINVAL)
    }

    fn build_san_cstr(cn: &str) -> Vec<u8> {
        if cn.eq_ignore_ascii_case("localhost") {
            return b"DNS:localhost,IP:127.0.0.1\0".to_vec();
        }
        let valid_dns = !cn.is_empty()
            && cn
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
        if !valid_dns {
            return b"DNS:localhost,IP:127.0.0.1\0".to_vec();
        }
        let mut out = Vec::with_capacity(4 + cn.len() + 27);
        out.extend_from_slice(b"DNS:");
        out.extend_from_slice(cn.as_bytes());
        out.extend_from_slice(b",DNS:localhost,IP:127.0.0.1\0");
        out
    }

    fn generate_serial_number() -> i64 {
        let mut bytes = [0u8; 8];
        if !crate::fill_random_bytes(&mut bytes) {
            return 1;
        }
        let positive = (u64::from_be_bytes(bytes) & 0x7FFF_FFFF_FFFF_FFFF) as i64;
        if positive > 0 { positive } else { 1 }
    }

    fn generate_ec_p256_key() -> Result<PkeyGuard, u32> {
        clear_openssl_errors();
        let ctx_ptr = unsafe { ffi::EVP_PKEY_CTX_new_id(EVP_PKEY_EC, core::ptr::null_mut()) };
        if ctx_ptr.is_null() {
            clear_openssl_errors();
            return Err(EIO);
        }
        let ctx_guard = PkeyCtxGuard(ctx_ptr);

        if unsafe { ffi::EVP_PKEY_keygen_init(ctx_guard.0) } <= 0 {
            clear_openssl_errors();
            return Err(EIO);
        }
        if unsafe { ffi::EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx_guard.0, NID_X9_62_PRIME256V1) }
            <= 0
        {
            clear_openssl_errors();
            return Err(EIO);
        }

        let mut pkey: *mut EvpPkey = core::ptr::null_mut();
        if unsafe { ffi::EVP_PKEY_keygen(ctx_guard.0, &mut pkey) } <= 0 || pkey.is_null() {
            clear_openssl_errors();
            return Err(EIO);
        }
        Ok(PkeyGuard(pkey))
    }

    /// テストやローカルサーバー用の自己署名証明書（Drop で自動解放）
    pub struct CertificateContext {
        x509: *mut X509,
        pkey: *mut EvpPkey,
    }

    // 生成後の X509 / EVP_PKEY は不変であり、OpenSSL 3.x の SSL_CTX_use_* は
    // 内部のアトミック参照カウントを加算するのみのためスレッド間で安全に共有できる。
    unsafe impl Send for CertificateContext {}
    unsafe impl Sync for CertificateContext {}

    impl CertificateContext {
        /// X.500 識別名（例: `"CN=localhost"`）から自己署名証明書を生成します。
        pub fn create_self_signed(subject_x500: &str) -> Result<Self, u32> {
            let cn = extract_cn(subject_x500)?;
            let cn_len = c_int::try_from(cn.len()).map_err(|_| EINVAL)?;
            let pkey_guard = generate_ec_p256_key()?;

            let x509 = unsafe { ffi::X509_new() };
            if x509.is_null() {
                clear_openssl_errors();
                return Err(EIO);
            }
            let cert = Self {
                x509,
                pkey: pkey_guard.into_raw(),
            };

            if unsafe { ffi::X509_set_version(cert.x509, X509_VERSION_3) } != 1 {
                clear_openssl_errors();
                return Err(EIO);
            }

            let serial_ptr = unsafe { ffi::X509_get_serialNumber(cert.x509) };
            if serial_ptr.is_null()
                || unsafe { ffi::ASN1_INTEGER_set_int64(serial_ptr, generate_serial_number()) } != 1
            {
                clear_openssl_errors();
                return Err(EIO);
            }

            let not_before = unsafe { ffi::X509_getm_notBefore(cert.x509) };
            let not_after = unsafe { ffi::X509_getm_notAfter(cert.x509) };
            if not_before.is_null()
                || not_after.is_null()
                || unsafe { ffi::X509_gmtime_adj(not_before, CERT_NOT_BEFORE_OFFSET_SECS) }
                    .is_null()
                || unsafe { ffi::X509_gmtime_adj(not_after, CERT_NOT_AFTER_OFFSET_SECS) }.is_null()
            {
                clear_openssl_errors();
                return Err(EIO);
            }

            let subject = unsafe { ffi::X509_get_subject_name(cert.x509) };
            if subject.is_null() {
                clear_openssl_errors();
                return Err(EIO);
            }
            let str_type = if cn.is_ascii() {
                MBSTRING_ASC
            } else {
                MBSTRING_UTF8
            };
            if unsafe {
                ffi::X509_NAME_add_entry_by_txt(
                    subject,
                    b"CN\0".as_ptr() as *const c_char,
                    str_type,
                    cn.as_ptr(),
                    cn_len,
                    -1,
                    0,
                )
            } != 1
            {
                clear_openssl_errors();
                return Err(EIO);
            }

            if unsafe { ffi::X509_set_issuer_name(cert.x509, subject) } != 1 {
                clear_openssl_errors();
                return Err(EIO);
            }

            if unsafe { ffi::X509_set_pubkey(cert.x509, cert.pkey) } != 1 {
                clear_openssl_errors();
                return Err(EIO);
            }

            let san = build_san_cstr(cn);
            let ext_ptr = unsafe {
                ffi::X509V3_EXT_conf_nid(
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    NID_SUBJECT_ALT_NAME,
                    san.as_ptr() as *const c_char,
                )
            };
            if ext_ptr.is_null() {
                clear_openssl_errors();
                return Err(EIO);
            }
            let ext_guard = X509ExtGuard(ext_ptr);
            if unsafe { ffi::X509_add_ext(cert.x509, ext_guard.0, -1) } != 1 {
                clear_openssl_errors();
                return Err(EIO);
            }
            drop(ext_guard);

            let md = unsafe { ffi::EVP_sha256() };
            if md.is_null() || unsafe { ffi::X509_sign(cert.x509, cert.pkey, md) } <= 0 {
                clear_openssl_errors();
                return Err(EIO);
            }

            Ok(cert)
        }
    }

    impl Drop for CertificateContext {
        fn drop(&mut self) {
            if !self.x509.is_null() {
                unsafe {
                    ffi::X509_free(self.x509);
                }
                self.x509 = core::ptr::null_mut();
            }
            if !self.pkey.is_null() {
                unsafe {
                    ffi::EVP_PKEY_free(self.pkey);
                }
                self.pkey = core::ptr::null_mut();
            }
        }
    }

    fn configure_protocol_versions(
        ctx: *mut SslCtx,
        enabled_protocols: u32,
    ) -> Result<(), SecurityStatus> {
        let (min_ver, max_ver) = if enabled_protocols == 0 {
            (TLS1_2_VERSION, TLS1_3_VERSION)
        } else {
            let allow_12 =
                (enabled_protocols & (SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_2_SERVER)) != 0;
            let allow_13 =
                (enabled_protocols & (SP_PROT_TLS1_3_CLIENT | SP_PROT_TLS1_3_SERVER)) != 0;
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
                    || unsafe { ffi::X509_VERIFY_PARAM_set1_ip_asc(param, c_ip.as_ptr().cast()) }
                        != 1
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

    fn map_openssl_error(ssl: *const Ssl, verify_certs: bool, _ssl_err: c_int) -> SecurityStatus {
        let verify_res = if ssl.is_null() {
            X509_V_OK
        } else {
            unsafe { ffi::SSL_get_verify_result(ssl) }
        };
        clear_openssl_errors();

        if verify_certs && verify_res != X509_V_OK {
            return match verify_res {
                X509_V_ERR_CERT_NOT_YET_VALID | X509_V_ERR_CERT_HAS_EXPIRED => SEC_E_CERT_EXPIRED,
                X509_V_ERR_HOSTNAME_MISMATCH | X509_V_ERR_IP_ADDRESS_MISMATCH => {
                    SEC_E_WRONG_PRINCIPAL
                }
                X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
                | X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN
                | X509_V_ERR_CERT_UNTRUSTED => SEC_E_UNTRUSTED_ROOT,
                X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT
                | X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
                | X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE => SEC_E_ISSUING_CA_UNTRUSTED,
                _ => SEC_E_CERT_UNKNOWN,
            };
        }

        SEC_E_INVALID_TOKEN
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
        pub fn new_client(
            verify_certs: bool,
            enabled_protocols: u32,
        ) -> Result<Self, SecurityStatus> {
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
        pub fn build_shutdown_token(
            &mut self,
            out_token: &mut Vec<u8>,
        ) -> Result<(), SecurityStatus> {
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
}

#[cfg(target_os = "windows")]
pub use windows::{CertificateContext, TlsSession};

#[cfg(target_os = "linux")]
pub use linux::{CertificateContext, TlsSession};

pub type SchannelSession = TlsSession;
