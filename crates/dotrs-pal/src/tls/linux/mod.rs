use crate::tls::{
    SEC_E_CERT_EXPIRED, SEC_E_CERT_UNKNOWN, SEC_E_INVALID_TOKEN, SEC_E_ISSUING_CA_UNTRUSTED,
    SEC_E_UNTRUSTED_ROOT, SEC_E_WRONG_PRINCIPAL, SecurityStatus,
};
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_long, c_void};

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

pub(super) const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
pub(super) const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
pub(super) const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
pub(super) const SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124;
pub(super) const TLS1_2_VERSION: c_long = 0x0303;
pub(super) const TLS1_3_VERSION: c_long = 0x0304;
pub(super) const SSL_VERIFY_NONE: c_int = 0x00;
pub(super) const SSL_VERIFY_PEER: c_int = 0x01;

pub(super) const SSL_ERROR_WANT_READ: c_int = 2;
pub(super) const SSL_ERROR_WANT_WRITE: c_int = 3;
pub(super) const SSL_ERROR_ZERO_RETURN: c_int = 6;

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

pub(super) const MAX_TLS_PLAINTEXT: usize = 16_384;
pub(super) const MAX_TLS_RECORD_PAYLOAD: usize = 18_432;

#[repr(C)]
pub(super) struct EvpPkey {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct EvpPkeyCtx {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct EvpMd {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct X509 {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct X509Name {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct X509Extension {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct Asn1Integer {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct Asn1Time {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct SslMethod {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct SslCtx {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct Ssl {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct Bio {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct BioMethod {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct X509VerifyParam {
    _private: [u8; 0],
}

pub(super) type VerifyCallback = Option<unsafe extern "C" fn(c_int, *mut c_void) -> c_int>;

pub(super) mod ffi {
    use super::{
        Asn1Integer, Asn1Time, Bio, BioMethod, EvpMd, EvpPkey, EvpPkeyCtx, Ssl, SslCtx, SslMethod,
        VerifyCallback, X509, X509Extension, X509Name, X509VerifyParam,
    };
    use core::ffi::{c_char, c_int, c_long, c_uchar, c_void};

    #[link(name = "ssl")]
    #[link(name = "crypto")]
    unsafe extern "C" {
        pub fn ERR_clear_error();

        pub fn EVP_PKEY_CTX_new_id(id: c_int, e: *mut c_void) -> *mut EvpPkeyCtx;
        pub fn EVP_PKEY_CTX_free(ctx: *mut EvpPkeyCtx);
        pub fn EVP_PKEY_keygen_init(ctx: *mut EvpPkeyCtx) -> c_int;
        pub fn EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx: *mut EvpPkeyCtx, nid: c_int) -> c_int;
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

pub(super) fn clear_openssl_errors() {
    unsafe {
        ffi::ERR_clear_error();
    }
}

pub(super) fn map_openssl_error(
    ssl: *const Ssl,
    verify_certs: bool,
    _ssl_err: c_int,
) -> SecurityStatus {
    let verify_res = if ssl.is_null() {
        X509_V_OK
    } else {
        unsafe { ffi::SSL_get_verify_result(ssl) }
    };
    clear_openssl_errors();

    if verify_certs && verify_res != X509_V_OK {
        return match verify_res {
            X509_V_ERR_CERT_NOT_YET_VALID | X509_V_ERR_CERT_HAS_EXPIRED => SEC_E_CERT_EXPIRED,
            X509_V_ERR_HOSTNAME_MISMATCH | X509_V_ERR_IP_ADDRESS_MISMATCH => SEC_E_WRONG_PRINCIPAL,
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
    pub(super) x509: *mut X509,
    pub(super) pkey: *mut EvpPkey,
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
            || unsafe { ffi::X509_gmtime_adj(not_before, CERT_NOT_BEFORE_OFFSET_SECS) }.is_null()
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

mod session;
pub use session::TlsSession;
