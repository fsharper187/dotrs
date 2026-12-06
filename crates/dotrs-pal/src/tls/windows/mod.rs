use super::SecurityStatus;
use alloc::vec::Vec;
use core::ffi::c_void;

pub(super) const SECBUFFER_VERSION: u32 = 0;
pub(super) const SECBUFFER_EMPTY: u32 = 0;
pub(super) const SECBUFFER_DATA: u32 = 1;
pub(super) const SECBUFFER_TOKEN: u32 = 2;
pub(super) const SECBUFFER_EXTRA: u32 = 5;
pub(super) const SECBUFFER_STREAM_TRAILER: u32 = 6;
pub(super) const SECBUFFER_STREAM_HEADER: u32 = 7;

pub(super) const SECPKG_CRED_INBOUND: u32 = 0x0000_0001;
pub(super) const SECPKG_CRED_OUTBOUND: u32 = 0x0000_0002;
pub(super) const SECURITY_NATIVE_DREP: u32 = 0x0000_0010;

pub(super) const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
pub(super) const SECPKG_ATTR_CONNECTION_INFO: u32 = 90;

const ISC_REQ_REPLAY_DETECT: u32 = 0x0000_0004;
const ISC_REQ_SEQUENCE_DETECT: u32 = 0x0000_0008;
const ISC_REQ_CONFIDENTIALITY: u32 = 0x0000_0010;
const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
const ISC_REQ_STREAM: u32 = 0x0000_8000;

pub(super) const ISC_FLAGS: u32 = ISC_REQ_SEQUENCE_DETECT
    | ISC_REQ_REPLAY_DETECT
    | ISC_REQ_CONFIDENTIALITY
    | ISC_REQ_ALLOCATE_MEMORY
    | ISC_REQ_STREAM;

const ASC_REQ_REPLAY_DETECT: u32 = 0x0000_0004;
const ASC_REQ_SEQUENCE_DETECT: u32 = 0x0000_0008;
const ASC_REQ_CONFIDENTIALITY: u32 = 0x0000_0010;
const ASC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
const ASC_REQ_STREAM: u32 = 0x0000_8000;

pub(super) const ASC_FLAGS: u32 = ASC_REQ_SEQUENCE_DETECT
    | ASC_REQ_REPLAY_DETECT
    | ASC_REQ_CONFIDENTIALITY
    | ASC_REQ_ALLOCATE_MEMORY
    | ASC_REQ_STREAM;

pub(super) const SCHANNEL_CRED_VERSION: u32 = 4;
pub(super) const SCH_CRED_NO_SERVERNAME_CHECK: u32 = 0x0000_0004;
pub(super) const SCH_CRED_MANUAL_CRED_VALIDATION: u32 = 0x0000_0008;
pub(super) const SCH_CRED_NO_DEFAULT_CREDS: u32 = 0x0000_0010;
pub(super) const SCH_CRED_AUTO_CRED_VALIDATION: u32 = 0x0000_0020;
pub(super) const SCH_USE_STRONG_CRYPTO: u32 = 0x0040_0000;

pub(super) const SCHANNEL_SHUTDOWN: u32 = 1;

const X509_ASN_ENCODING: u32 = 0x0000_0001;
const CERT_X500_NAME_STR: u32 = 3;
const ERROR_INVALID_PARAMETER: u32 = 87;

// Microsoft Unified Security Protocol Provider (UTF-16 NULL終端)
pub(super) const UNISP_NAME_W: &[u16] = &[
    0x004D, 0x0069, 0x0063, 0x0072, 0x006F, 0x0073, 0x006F, 0x0066, 0x0074, 0x0020, 0x0055, 0x006E,
    0x0069, 0x0066, 0x0069, 0x0065, 0x0064, 0x0020, 0x0053, 0x0065, 0x0063, 0x0075, 0x0072, 0x0069,
    0x0074, 0x0079, 0x0020, 0x0050, 0x0072, 0x006F, 0x0074, 0x006F, 0x0063, 0x006F, 0x006C, 0x0020,
    0x0050, 0x0072, 0x006F, 0x0076, 0x0069, 0x0064, 0x0065, 0x0072, 0x0000,
];

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct SecHandle {
    dwLower: usize,
    dwUpper: usize,
}

impl SecHandle {
    pub(super) const fn invalid() -> Self {
        Self {
            dwLower: usize::MAX,
            dwUpper: usize::MAX,
        }
    }

    pub(super) const fn is_valid(&self) -> bool {
        self.dwLower != usize::MAX || self.dwUpper != usize::MAX
    }
}

#[repr(C)]
#[allow(dead_code)]
pub(super) struct SecBuffer {
    pub(super) cbBuffer: u32,
    pub(super) BufferType: u32,
    pub(super) pvBuffer: *mut c_void,
}

#[repr(C)]
#[allow(dead_code)]
pub(super) struct SecBufferDesc {
    pub(super) ulVersion: u32,
    pub(super) cBuffers: u32,
    pub(super) pBuffers: *mut SecBuffer,
}

#[repr(C)]
#[allow(dead_code)]
pub(super) struct SCHANNEL_CRED {
    pub(super) dwVersion: u32,
    pub(super) cCreds: u32,
    pub(super) paCred: *const *const c_void,
    pub(super) hRootStore: *mut c_void,
    pub(super) cMappers: u32,
    pub(super) aphMappers: *mut *mut c_void,
    pub(super) cSupportedAlgs: u32,
    pub(super) palgSupportedAlgs: *mut u32,
    pub(super) grbitEnabledProtocols: u32,
    pub(super) dwMinimumCipherStrength: u32,
    pub(super) dwMaximumCipherStrength: u32,
    pub(super) dwSessionLifespan: u32,
    pub(super) dwFlags: u32,
    pub(super) dwCredFormat: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
pub(super) struct SecPkgContext_StreamSizes {
    pub(super) cbHeader: u32,
    pub(super) cbTrailer: u32,
    pub(super) cbMaximumMessage: u32,
    pub(super) cBuffers: u32,
    pub(super) cbBlockSize: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
pub(super) struct SecPkgContext_ConnectionInfo {
    pub(super) dwProtocol: u32,
    pub(super) aiCipher: u32,
    pub(super) dwCipherStrength: u32,
    pub(super) aiHash: u32,
    pub(super) dwHashStrength: u32,
    pub(super) aiExch: u32,
    pub(super) dwExchStrength: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct CRYPTOAPI_BLOB {
    cbData: u32,
    pbData: *mut u8,
}

#[link(name = "secur32")]
unsafe extern "system" {
    pub(super) fn AcquireCredentialsHandleW(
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

    pub(super) fn FreeCredentialsHandle(phCredential: *mut SecHandle) -> SecurityStatus;

    pub(super) fn InitializeSecurityContextW(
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

    pub(super) fn AcceptSecurityContext(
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

    pub(super) fn CompleteAuthToken(
        phContext: *const SecHandle,
        pToken: *mut SecBufferDesc,
    ) -> SecurityStatus;

    pub(super) fn DeleteSecurityContext(phContext: *mut SecHandle) -> SecurityStatus;
    pub(super) fn FreeContextBuffer(pvContextBuffer: *mut c_void) -> SecurityStatus;

    pub(super) fn QueryContextAttributesW(
        phContext: *const SecHandle,
        ulAttribute: u32,
        pBuffer: *mut c_void,
    ) -> SecurityStatus;

    pub(super) fn ApplyControlToken(
        phContext: *const SecHandle,
        pInput: *mut SecBufferDesc,
    ) -> SecurityStatus;

    pub(super) fn EncryptMessage(
        phContext: *const SecHandle,
        fQOP: u32,
        pMessage: *mut SecBufferDesc,
        MessageSeqNo: u32,
    ) -> SecurityStatus;

    pub(super) fn DecryptMessage(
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

pub(super) fn to_wide_null(s: &str) -> Result<Vec<u16>, u32> {
    if s.as_bytes().contains(&0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// テストやローカルサーバー用の自己署名証明書（Drop で自動解放）
pub struct CertificateContext {
    pub(super) ptr: *const c_void,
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

mod session;
pub use session::TlsSession;
