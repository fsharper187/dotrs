#[cfg(target_os = "windows")]
mod windows {
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::mem::size_of;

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

    pub const SP_PROT_TLS1_2_SERVER: u32 = 0x0000_0400;
    pub const SP_PROT_TLS1_2_CLIENT: u32 = 0x0000_0800;
    pub const SP_PROT_TLS1_3_SERVER: u32 = 0x0000_1000;
    pub const SP_PROT_TLS1_3_CLIENT: u32 = 0x0000_2000;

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

    /// Windows SChannel 暗号化セッションのステートマシン（I/O 非依存）
    pub struct SchannelSession {
        role: TlsRole,
        cred: SecHandle,
        context: SecHandle,
        stream_sizes: SecPkgContext_StreamSizes,
    }

    unsafe impl Send for SchannelSession {}

    impl SchannelSession {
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

    impl Drop for SchannelSession {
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

#[cfg(target_os = "windows")]
pub use windows::{
    CertificateContext, DecryptStep, HandshakeStep, SEC_E_ALGORITHM_MISMATCH, SEC_E_CERT_EXPIRED,
    SEC_E_CERT_UNKNOWN, SEC_E_INVALID_TOKEN, SEC_E_ISSUING_CA_UNTRUSTED, SEC_E_MESSAGE_ALTERED,
    SEC_E_OUT_OF_SEQUENCE, SEC_E_UNTRUSTED_ROOT, SEC_E_WRONG_PRINCIPAL, SP_PROT_TLS1_2_CLIENT,
    SP_PROT_TLS1_2_SERVER, SP_PROT_TLS1_3_CLIENT, SP_PROT_TLS1_3_SERVER, SchannelSession,
    SecurityStatus, TlsRole,
};
