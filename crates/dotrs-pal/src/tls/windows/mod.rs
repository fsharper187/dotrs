use super::SecurityStatus;
use alloc::vec::Vec;
use core::ffi::{c_char, c_void};

pub(super) const SECBUFFER_VERSION: u32 = 0;
pub(super) const SECBUFFER_EMPTY: u32 = 0;
pub(super) const SECBUFFER_DATA: u32 = 1;
pub(super) const SECBUFFER_TOKEN: u32 = 2;
pub(super) const SECBUFFER_EXTRA: u32 = 5;
pub(super) const SECBUFFER_STREAM_TRAILER: u32 = 6;
pub(super) const SECBUFFER_STREAM_HEADER: u32 = 7;
pub(super) const SECBUFFER_APPLICATION_PROTOCOLS: u32 = 18;

pub(super) const SECPKG_CRED_INBOUND: u32 = 0x0000_0001;
pub(super) const SECPKG_CRED_OUTBOUND: u32 = 0x0000_0002;
pub(super) const SECURITY_NATIVE_DREP: u32 = 0x0000_0010;

pub(super) const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
pub(super) const SECPKG_ATTR_APPLICATION_PROTOCOL: u32 = 35;
pub(super) const SECPKG_ATTR_REMOTE_CERT_CONTEXT: u32 = 83;
pub(super) const SECPKG_ATTR_CONNECTION_INFO: u32 = 90;

pub(super) const PROTO_NEGO_STATUS_SUCCESS: u32 = 1;
pub(super) const PROTO_NEGO_EXT_ALPN: u32 = 2;

const ISC_REQ_REPLAY_DETECT: u32 = 0x0000_0004;
const ISC_REQ_SEQUENCE_DETECT: u32 = 0x0000_0008;
const ISC_REQ_CONFIDENTIALITY: u32 = 0x0000_0010;
const ISC_REQ_USE_SUPPLIED_CREDS: u32 = 0x0000_0080;
const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
const ISC_REQ_STREAM: u32 = 0x0000_8000;

pub(super) const ISC_FLAGS: u32 = ISC_REQ_SEQUENCE_DETECT
    | ISC_REQ_REPLAY_DETECT
    | ISC_REQ_CONFIDENTIALITY
    | ISC_REQ_USE_SUPPLIED_CREDS
    | ISC_REQ_ALLOCATE_MEMORY
    | ISC_REQ_STREAM;

const ASC_REQ_REPLAY_DETECT: u32 = 0x0000_0004;
const ASC_REQ_SEQUENCE_DETECT: u32 = 0x0000_0008;
const ASC_REQ_CONFIDENTIALITY: u32 = 0x0000_0010;
const ASC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
const ASC_REQ_STREAM: u32 = 0x0000_8000;
pub(super) const ASC_REQ_MUTUAL_AUTH: u32 = 0x0000_0002;

pub(super) const ASC_FLAGS: u32 = ASC_REQ_SEQUENCE_DETECT
    | ASC_REQ_REPLAY_DETECT
    | ASC_REQ_CONFIDENTIALITY
    | ASC_REQ_ALLOCATE_MEMORY
    | ASC_REQ_STREAM;

pub(super) const SCHANNEL_CRED_VERSION: u32 = 4;
pub(super) const SCH_CRED_NO_SERVERNAME_CHECK: u32 = 0x0000_0004;
pub(super) const SCH_CRED_MANUAL_CRED_VALIDATION: u32 = 0x0000_0008;
pub(super) const SCH_CRED_NO_DEFAULT_CREDS: u32 = 0x0000_0010;
pub(super) const SCH_CRED_USE_SUPPLIED_CREDS: u32 = 0x0000_0010;
pub(super) const SCH_CRED_AUTO_CRED_VALIDATION: u32 = 0x0000_0020;
pub(super) const SCH_USE_STRONG_CRYPTO: u32 = 0x0040_0000;

pub(super) const SCHANNEL_SHUTDOWN: u32 = 1;
pub(super) const SEC_I_INCOMPLETE_CREDENTIALS: SecurityStatus = 0x0009_0320;

pub(super) const AUTHTYPE_CLIENT: u32 = 1;
pub(super) const AUTHTYPE_SERVER: u32 = 2;
pub(super) const CERT_CHAIN_POLICY_SSL: *const c_char = 4usize as *const c_char;
pub(super) const CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_0004;
pub(super) const USAGE_MATCH_TYPE_AND: u32 = 0;

pub(super) const CERT_E_EXPIRED: u32 = 0x800B_0101;
pub(super) const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
pub(super) const CERT_E_CHAINING: u32 = 0x800B_010A;
pub(super) const CERT_E_CN_NO_MATCH: u32 = 0x800B_010F;
pub(super) const CERT_E_INVALID_NAME: u32 = 0x800B_0114;

pub(super) const X509_ASN_ENCODING: u32 = 0x0000_0001;
pub(super) const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
pub(super) const ENCODING_BOTH: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
pub(super) const CERT_X500_NAME_STR: u32 = 3;

pub(super) const CERT_STORE_PROV_MEMORY: *const c_char = 2usize as *const c_char;
pub(super) const CERT_STORE_ADD_ALWAYS: u32 = 4;
pub(super) const CERT_CREATE_SELFSIGN_NO_KEY_INFO: u32 = 0x0000_0002;

pub(super) const CERT_KEY_PROV_INFO_PROP_ID: u32 = 2;
pub(super) const CERT_KEY_CONTEXT_PROP_ID: u32 = 5;
pub(super) const CERT_NCRYPT_KEY_HANDLE_PROP_ID: u32 = 78;
pub(super) const CERT_NCRYPT_KEY_SPEC: u32 = 0xFFFF_FFFF;

pub(super) const CRYPT_ACQUIRE_SILENT_FLAG: u32 = 0x0000_0040;
pub(super) const CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG: u32 = 0x0004_0000;
pub(super) const CRYPT_DECODE_ALLOC_FLAG: u32 = 0x0000_8000;

pub(super) const CRYPT_EXPORTABLE: u32 = 0x0000_0001;
pub(super) const PKCS12_PREFER_CNG_KSP: u32 = 0x0000_0100;
pub(super) const PKCS12_NO_PERSIST_KEY: u32 = 0x0000_8000;
pub(super) const REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY: u32 = 0x0000_0002;
pub(super) const EXPORT_PRIVATE_KEYS: u32 = 0x0000_0004;

pub(super) const PKCS_RSA_PRIVATE_KEY: *const c_char = 43usize as *const c_char;

pub(super) const NCRYPT_ALLOW_EXPORT_FLAG: u32 = 0x0000_0001;
pub(super) const NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG: u32 = 0x0000_0002;
pub(super) const NCRYPT_SILENT_FLAG: u32 = 0x0000_0040;
pub(super) const NCRYPT_DO_NOT_FINALIZE_FLAG: u32 = 0x0000_0400;

pub(super) const BCRYPT_ECDSA_PRIVATE_P256_MAGIC: u32 = 0x3253_4345;
pub(super) const BCRYPT_ECDSA_PRIVATE_P384_MAGIC: u32 = 0x3453_4345;
pub(super) const BCRYPT_PAD_PKCS1: u32 = 0x0000_0002;

pub(super) const NCRYPTBUFFER_VERSION: u32 = 0;
pub(super) const NCRYPTBUFFER_PKCS_ALG_OID: u32 = 41;
pub(super) const NCRYPTBUFFER_PKCS_ALG_PARAM: u32 = 42;
pub(super) const NCRYPTBUFFER_PKCS_KEY_NAME: u32 = 45;
pub(super) const NCRYPTBUFFER_PKCS_SECRET: u32 = 46;

pub(super) const ERROR_INVALID_PARAMETER: u32 = 87;
pub(super) const CRYPT_E_BAD_ENCODE: u32 = 0x8009_2002;
pub(super) const CRYPT_E_NOT_FOUND: u32 = 0x8009_2004;
pub(super) const NTE_BAD_KEY: u32 = 0x8009_0003;
pub(super) const NTE_FAIL: u32 = 0x8009_0020;

// Microsoft Unified Security Protocol Provider (UTF-16 NULL終端)
pub(super) const UNISP_NAME_W: &[u16] = &[
    0x004D, 0x0069, 0x0063, 0x0072, 0x006F, 0x0073, 0x006F, 0x0066, 0x0074, 0x0020, 0x0055, 0x006E,
    0x0069, 0x0066, 0x0069, 0x0065, 0x0064, 0x0020, 0x0053, 0x0065, 0x0063, 0x0075, 0x0072, 0x0069,
    0x0074, 0x0079, 0x0020, 0x0050, 0x0072, 0x006F, 0x0074, 0x006F, 0x0063, 0x006F, 0x006C, 0x0020,
    0x0050, 0x0072, 0x006F, 0x0076, 0x0069, 0x0064, 0x0065, 0x0072, 0x0000,
];

// "Microsoft Software Key Storage Provider\0"
pub(super) const MS_KEY_STORAGE_PROVIDER_W: &[u16] = &[
    0x004D, 0x0069, 0x0063, 0x0072, 0x006F, 0x0073, 0x006F, 0x0066, 0x0074, 0x0020, 0x0053, 0x006F,
    0x0066, 0x0074, 0x0077, 0x0061, 0x0072, 0x0065, 0x0020, 0x004B, 0x0065, 0x0079, 0x0020, 0x0053,
    0x0074, 0x006F, 0x0072, 0x0061, 0x0067, 0x0065, 0x0020, 0x0050, 0x0072, 0x006F, 0x0076, 0x0069,
    0x0064, 0x0065, 0x0072, 0x0000,
];

// "ECDSA_P256\0"
pub(super) const ECDSA_P256_W: &[u16] = &[
    0x0045, 0x0043, 0x0044, 0x0053, 0x0041, 0x005F, 0x0050, 0x0032, 0x0035, 0x0036, 0x0000,
];

// "Export Policy\0"
pub(super) const EXPORT_POLICY_W: &[u16] = &[
    0x0045, 0x0078, 0x0070, 0x006F, 0x0072, 0x0074, 0x0020, 0x0050, 0x006F, 0x006C, 0x0069, 0x0063,
    0x0079, 0x0000,
];

// "ECCPRIVATEBLOB\0"
pub(super) const ECCPRIVATEBLOB_W: &[u16] = &[
    0x0045, 0x0043, 0x0043, 0x0050, 0x0052, 0x0049, 0x0056, 0x0041, 0x0054, 0x0045, 0x0042, 0x004C,
    0x004F, 0x0042, 0x0000,
];

// "PKCS8_PRIVATEKEY\0"
pub(super) const PKCS8_PRIVATEKEY_W: &[u16] = &[
    0x0050, 0x004B, 0x0043, 0x0053, 0x0038, 0x005F, 0x0050, 0x0052, 0x0049, 0x0056, 0x0041, 0x0054,
    0x0045, 0x004B, 0x0045, 0x0059, 0x0000,
];

// "CAPIPRIVATEBLOB\0"
pub(super) const CAPIPRIVATEBLOB_W: &[u16] = &[
    0x0043, 0x0041, 0x0050, 0x0049, 0x0050, 0x0052, 0x0049, 0x0056, 0x0041, 0x0054, 0x0045, 0x0042,
    0x004C, 0x004F, 0x0042, 0x0000,
];

// "SHA256\0"
pub(super) const SHA256_W: &[u16] = &[0x0053, 0x0048, 0x0041, 0x0032, 0x0035, 0x0036, 0x0000];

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
pub(super) struct SecPkgContext_ApplicationProtocol {
    pub(super) ProtoNegoStatus: u32,
    pub(super) ProtoNegoExt: u32,
    pub(super) ProtocolIdSize: u8,
    pub(super) ProtocolId: [u8; 255],
}

impl Default for SecPkgContext_ApplicationProtocol {
    fn default() -> Self {
        Self {
            ProtoNegoStatus: 0,
            ProtoNegoExt: 0,
            ProtocolIdSize: 0,
            ProtocolId: [0u8; 255],
        }
    }
}

#[repr(C)]
pub(super) struct CERT_ENHKEY_USAGE {
    pub(super) cUsageIdentifier: u32,
    pub(super) rgpszUsageIdentifier: *mut *mut c_char,
}

#[repr(C)]
pub(super) struct CERT_USAGE_MATCH {
    pub(super) dwType: u32,
    pub(super) Usage: CERT_ENHKEY_USAGE,
}

#[repr(C)]
pub(super) struct CERT_CHAIN_PARA {
    pub(super) cbSize: u32,
    pub(super) RequestedUsage: CERT_USAGE_MATCH,
}

#[repr(C)]
pub(super) struct CERT_CHAIN_ENGINE_CONFIG {
    pub(super) cbSize: u32,
    pub(super) hRestrictedRoot: *mut c_void,
    pub(super) hRestrictedTrust: *mut c_void,
    pub(super) hRestrictedOther: *mut c_void,
    pub(super) cAdditionalStore: u32,
    pub(super) rghAdditionalStore: *mut *mut c_void,
    pub(super) dwFlags: u32,
    pub(super) dwUrlRetrievalTimeout: u32,
    pub(super) MaximumCachedCertificates: u32,
    pub(super) CycleDetectionModulus: u32,
    pub(super) hExclusiveRoot: *mut c_void,
    pub(super) hExclusiveTrustedPeople: *mut c_void,
    pub(super) dwExclusiveFlags: u32,
}

#[repr(C)]
pub(super) struct SSL_EXTRA_CERT_CHAIN_POLICY_PARA {
    pub(super) cbSize: u32,
    pub(super) dwAuthType: u32,
    pub(super) fdwChecks: u32,
    pub(super) pwszServerName: *mut u16,
}

#[repr(C)]
pub(super) struct CERT_CHAIN_POLICY_PARA {
    pub(super) cbSize: u32,
    pub(super) dwFlags: u32,
    pub(super) pvExtraPolicyPara: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
pub(super) struct CERT_CHAIN_POLICY_STATUS {
    pub(super) cbSize: u32,
    pub(super) dwError: u32,
    pub(super) lChainIndex: i32,
    pub(super) lElementIndex: i32,
    pub(super) pvExtraPolicyStatus: *mut c_void,
}

#[repr(C)]
pub(super) struct CRYPTOAPI_BLOB {
    pub(super) cbData: u32,
    pub(super) pbData: *mut u8,
}

#[repr(C)]
pub(super) struct CRYPT_BIT_BLOB {
    pub(super) cbData: u32,
    pub(super) pbData: *mut u8,
    pub(super) cUnusedBits: u32,
}

#[repr(C)]
pub(super) struct CRYPT_ALGORITHM_IDENTIFIER {
    pub(super) pszObjId: *mut c_char,
    pub(super) Parameters: CRYPTOAPI_BLOB,
}

#[repr(C)]
pub(super) struct CERT_PUBLIC_KEY_INFO {
    pub(super) Algorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub(super) PublicKey: CRYPT_BIT_BLOB,
}

#[repr(C)]
pub(super) struct CERT_FILETIME {
    pub(super) dwLowDateTime: u32,
    pub(super) dwHighDateTime: u32,
}

#[repr(C)]
pub(super) struct CERT_INFO {
    pub(super) dwVersion: u32,
    pub(super) SerialNumber: CRYPTOAPI_BLOB,
    pub(super) SignatureAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub(super) Issuer: CRYPTOAPI_BLOB,
    pub(super) NotBefore: CERT_FILETIME,
    pub(super) NotAfter: CERT_FILETIME,
    pub(super) Subject: CRYPTOAPI_BLOB,
    pub(super) SubjectPublicKeyInfo: CERT_PUBLIC_KEY_INFO,
    pub(super) IssuerUniqueId: CRYPT_BIT_BLOB,
    pub(super) SubjectUniqueId: CRYPT_BIT_BLOB,
    pub(super) cExtension: u32,
    pub(super) rgExtension: *mut c_void,
}

#[repr(C)]
pub(super) struct CERT_CONTEXT {
    pub(super) dwCertEncodingType: u32,
    pub(super) pbCertEncoded: *mut u8,
    pub(super) cbCertEncoded: u32,
    pub(super) pCertInfo: *mut CERT_INFO,
    pub(super) hCertStore: *mut c_void,
}

#[repr(C)]
pub(super) struct CERT_KEY_CONTEXT {
    pub(super) cbSize: u32,
    pub(super) hCryptProvOrNCryptKey: usize,
    pub(super) dwKeySpec: u32,
}

#[repr(C)]
pub(super) struct CRYPT_KEY_PROV_INFO {
    pub(super) pwszContainerName: *const u16,
    pub(super) pwszProvName: *const u16,
    pub(super) dwProvType: u32,
    pub(super) dwFlags: u32,
    pub(super) cProvParam: u32,
    pub(super) rgProvParam: *mut c_void,
    pub(super) dwKeySpec: u32,
}

#[repr(C)]
pub(super) struct NCryptBuffer {
    pub(super) cbBuffer: u32,
    pub(super) BufferType: u32,
    pub(super) pvBuffer: *mut c_void,
}

#[repr(C)]
pub(super) struct NCryptBufferDesc {
    pub(super) ulVersion: u32,
    pub(super) cBuffers: u32,
    pub(super) pBuffers: *mut NCryptBuffer,
}

#[repr(C)]
pub(super) struct BCRYPT_ECCKEY_BLOB {
    pub(super) dwMagic: u32,
    pub(super) cbKey: u32,
}

#[repr(C)]
pub(super) struct BCRYPT_PKCS1_PADDING_INFO {
    pub(super) pszAlgId: *const u16,
}

#[repr(C)]
pub(super) struct Pkcs12PbeParamsWithSalt {
    pub(super) i_iterations: i32,
    pub(super) cb_salt: u32,
    pub(super) salt: [u8; 8],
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
    pub(super) fn CertStrToNameW(
        dwCertEncodingType: u32,
        pszX500: *const u16,
        dwStrType: u32,
        pvReserved: *mut c_void,
        pbEncoded: *mut u8,
        pcbEncoded: *mut u32,
        ppszError: *mut *const u16,
    ) -> i32;

    pub(super) fn CertCreateSelfSignCertificate(
        hCryptProvOrNCryptKey: usize,
        pSubjectIssuerBlob: *const CRYPTOAPI_BLOB,
        dwFlags: u32,
        pKeyProvInfo: *const c_void,
        pSignatureAlgorithm: *const CRYPT_ALGORITHM_IDENTIFIER,
        pStartTime: *const c_void,
        pEndTime: *const c_void,
        pExtensions: *const c_void,
    ) -> *const c_void;

    pub(super) fn CertFreeCertificateContext(pCertContext: *const c_void) -> i32;
    pub(super) fn CertDuplicateCertificateContext(pCertContext: *const c_void) -> *const c_void;

    pub(super) fn CertOpenStore(
        lpszStoreProvider: *const c_char,
        dwEncodingType: u32,
        hCryptProv: usize,
        dwFlags: u32,
        pvPara: *const c_void,
    ) -> *mut c_void;

    pub(super) fn CertCloseStore(hCertStore: *mut c_void, dwFlags: u32) -> i32;
    pub(super) fn CertDuplicateStore(hCertStore: *mut c_void) -> *mut c_void;

    pub(super) fn CertCreateCertificateChainEngine(
        pConfig: *const CERT_CHAIN_ENGINE_CONFIG,
        phChainEngine: *mut *mut c_void,
    ) -> i32;
    pub(super) fn CertFreeCertificateChainEngine(hChainEngine: *mut c_void);

    pub(super) fn CertGetCertificateChain(
        hChainEngine: *mut c_void,
        pCertContext: *const c_void,
        pTime: *const c_void,
        hAdditionalStore: *mut c_void,
        pChainPara: *const CERT_CHAIN_PARA,
        dwFlags: u32,
        pvReserved: *mut c_void,
        ppChainContext: *mut *const c_void,
    ) -> i32;
    pub(super) fn CertFreeCertificateChain(pChainContext: *const c_void);

    pub(super) fn CertVerifyCertificateChainPolicy(
        pszPolicyOID: *const c_char,
        pChainContext: *const c_void,
        pPolicyPara: *const CERT_CHAIN_POLICY_PARA,
        pPolicyStatus: *mut CERT_CHAIN_POLICY_STATUS,
    ) -> i32;

    pub(super) fn CertAddEncodedCertificateToStore(
        hCertStore: *mut c_void,
        dwCertEncodingType: u32,
        pbCertEncoded: *const u8,
        cbCertEncoded: u32,
        dwAddDisposition: u32,
        ppCertContext: *mut *const c_void,
    ) -> i32;

    pub(super) fn CertEnumCertificatesInStore(
        hCertStore: *mut c_void,
        pPrevCertContext: *const c_void,
    ) -> *const c_void;

    pub(super) fn CertGetCertificateContextProperty(
        pCertContext: *const c_void,
        dwPropId: u32,
        pvData: *mut c_void,
        pcbData: *mut u32,
    ) -> i32;

    pub(super) fn CertSetCertificateContextProperty(
        pCertContext: *const c_void,
        dwPropId: u32,
        dwFlags: u32,
        pvData: *const c_void,
    ) -> i32;

    pub(super) fn CryptAcquireCertificatePrivateKey(
        pCert: *const c_void,
        dwFlags: u32,
        pvParameters: *mut c_void,
        phCryptProvOrNCryptKey: *mut usize,
        pdwKeySpec: *mut u32,
        pfCallerFreeProvOrNCryptKey: *mut i32,
    ) -> i32;

    pub(super) fn CryptDecodeObjectEx(
        dwCertEncodingType: u32,
        lpszStructType: *const c_char,
        pbEncoded: *const u8,
        cbEncoded: u32,
        dwFlags: u32,
        pDecodePara: *mut c_void,
        pvStructInfo: *mut c_void,
        pcbStructInfo: *mut u32,
    ) -> i32;

    pub(super) fn CryptImportPublicKeyInfoEx2(
        dwCertEncodingType: u32,
        pInfo: *const CERT_PUBLIC_KEY_INFO,
        dwFlags: u32,
        pvAuxInfo: *mut c_void,
        phKey: *mut *mut c_void,
    ) -> i32;

    pub(super) fn PFXImportCertStore(
        pPFX: *mut CRYPTOAPI_BLOB,
        szPassword: *const u16,
        dwFlags: u32,
    ) -> *mut c_void;

    pub(super) fn PFXExportCertStoreEx(
        hStore: *mut c_void,
        pPFX: *mut CRYPTOAPI_BLOB,
        szPassword: *const u16,
        pvReserved: *mut c_void,
        dwFlags: u32,
    ) -> i32;
}

#[link(name = "ncrypt")]
unsafe extern "system" {
    pub(super) fn NCryptOpenStorageProvider(
        phProvider: *mut usize,
        pszProviderName: *const u16,
        dwFlags: u32,
    ) -> i32;

    pub(super) fn NCryptCreatePersistedKey(
        hProvider: usize,
        phKey: *mut usize,
        pszAlgId: *const u16,
        pszKeyName: *const u16,
        dwLegacyKeySpec: u32,
        dwFlags: u32,
    ) -> i32;

    pub(super) fn NCryptSetProperty(
        hObject: usize,
        pszProperty: *const u16,
        pbInput: *const u8,
        cbInput: u32,
        dwFlags: u32,
    ) -> i32;

    pub(super) fn NCryptFinalizeKey(hKey: usize, dwFlags: u32) -> i32;

    pub(super) fn NCryptImportKey(
        hProvider: usize,
        hImportKey: usize,
        pszBlobType: *const u16,
        pParameterList: *const NCryptBufferDesc,
        phKey: *mut usize,
        pbData: *const u8,
        cbData: u32,
        dwFlags: u32,
    ) -> i32;

    pub(super) fn NCryptExportKey(
        hKey: usize,
        hExportKey: usize,
        pszBlobType: *const u16,
        pParameterList: *const NCryptBufferDesc,
        pbOutput: *mut u8,
        cbOutput: u32,
        pcbResult: *mut u32,
        dwFlags: u32,
    ) -> i32;

    pub(super) fn NCryptSignHash(
        hKey: usize,
        pPaddingInfo: *const c_void,
        pbHashValue: *const u8,
        cbHashValue: u32,
        pbSignature: *mut u8,
        cbSignature: u32,
        pcbResult: *mut u32,
        dwFlags: u32,
    ) -> i32;

    pub(super) fn NCryptFreeObject(hObject: usize) -> i32;
    pub(super) fn NCryptOpenKey(
        hProvider: usize,
        phKey: *mut usize,
        pszKeyName: *const u16,
        dwLegacyKeySpec: u32,
        dwFlags: u32,
    ) -> i32;
    pub(super) fn NCryptDeleteKey(hKey: usize, dwFlags: u32) -> i32;
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    pub(super) fn BCryptVerifySignature(
        hKey: *mut c_void,
        pPaddingInfo: *const c_void,
        pbHash: *const u8,
        cbHash: u32,
        pbSignature: *const u8,
        cbSignature: u32,
        dwFlags: u32,
    ) -> i32;

    pub(super) fn BCryptDestroyKey(hKey: *mut c_void) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLastError() -> u32;
    pub(super) fn LocalFree(hMem: *mut c_void) -> *mut c_void;
}

pub(super) fn last_win32_error() -> u32 {
    unsafe { GetLastError() }
}

pub(super) fn to_wide_null(s: &str) -> Result<Vec<u16>, u32> {
    if s.as_bytes().contains(&0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

mod cert;
mod key;
mod pem;
mod session;

pub use cert::{CertificateContext, RootCertStore};
pub use session::TlsSession;
