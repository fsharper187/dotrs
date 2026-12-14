use crate::tls::{
    SEC_E_APPLICATION_PROTOCOL_MISMATCH, SEC_E_CERT_EXPIRED, SEC_E_CERT_UNKNOWN,
    SEC_E_INVALID_TOKEN, SEC_E_ISSUING_CA_UNTRUSTED, SEC_E_NO_CREDENTIALS, SEC_E_UNTRUSTED_ROOT,
    SEC_E_WRONG_PRINCIPAL, SecurityStatus,
};
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_void};
use core::sync::atomic::{AtomicBool, Ordering};

pub(super) const EIO: u32 = 5;
pub(super) const EINVAL: u32 = 22;
pub(super) const EILSEQ: u32 = 84;

pub(super) const SSL_CTRL_EXTRA_CHAIN_CERT: c_int = 14;
pub(super) const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
pub(super) const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
pub(super) const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
pub(super) const SSL_CTRL_SET_MAX_PROTO_VERSION: c_int = 124;
pub(super) const TLS1_2_VERSION: c_long = 0x0303;
pub(super) const TLS1_3_VERSION: c_long = 0x0304;
pub(super) const SSL_VERIFY_NONE: c_int = 0x00;
pub(super) const SSL_VERIFY_PEER: c_int = 0x01;
pub(super) const SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02;

pub(super) const SSL_TLSEXT_ERR_OK: c_int = 0;
pub(super) const SSL_TLSEXT_ERR_ALERT_FATAL: c_int = 2;

pub(super) const ERR_LIB_X509: u32 = 11;
pub(super) const ERR_LIB_SSL: u32 = 20;
pub(super) const X509_R_CERT_ALREADY_IN_HASH_TABLE: u32 = 101;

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

#[repr(C)]
pub(super) struct Pkcs12 {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct OpenSslStack {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct X509Store {
    _private: [u8; 0],
}

pub(super) type VerifyCallback = Option<unsafe extern "C" fn(c_int, *mut c_void) -> c_int>;
pub(super) type PemPasswordCb =
    Option<unsafe extern "C" fn(*mut c_char, c_int, c_int, *mut c_void) -> c_int>;
pub(super) type AlpnSelectCb = Option<
    unsafe extern "C" fn(
        *mut Ssl,
        *mut *const c_uchar,
        *mut c_uchar,
        *const c_uchar,
        c_uint,
        *mut c_void,
    ) -> c_int,
>;

pub(super) mod ffi {
    use super::{
        AlpnSelectCb, Asn1Integer, Asn1Time, Bio, BioMethod, EvpMd, EvpPkey, EvpPkeyCtx,
        OpenSslStack, PemPasswordCb, Pkcs12, Ssl, SslCtx, SslMethod, VerifyCallback, X509,
        X509Extension, X509Name, X509Store, X509VerifyParam,
    };
    use core::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};

    #[link(name = "ssl")]
    #[link(name = "crypto")]
    unsafe extern "C" {
        pub fn ERR_clear_error();
        pub fn ERR_peek_error() -> c_ulong;

        pub fn EVP_PKEY_CTX_new_id(id: c_int, e: *mut c_void) -> *mut EvpPkeyCtx;
        pub fn EVP_PKEY_CTX_free(ctx: *mut EvpPkeyCtx);
        pub fn EVP_PKEY_keygen_init(ctx: *mut EvpPkeyCtx) -> c_int;
        pub fn EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx: *mut EvpPkeyCtx, nid: c_int) -> c_int;
        pub fn EVP_PKEY_keygen(ctx: *mut EvpPkeyCtx, ppkey: *mut *mut EvpPkey) -> c_int;
        pub fn EVP_PKEY_free(pkey: *mut EvpPkey);
        pub fn EVP_sha256() -> *const EvpMd;

        pub fn X509_new() -> *mut X509;
        pub fn X509_free(x: *mut X509);
        pub fn X509_up_ref(a: *mut X509) -> c_int;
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
        pub fn X509_check_private_key(x509: *const X509, pkey: *const EvpPkey) -> c_int;

        pub fn BIO_s_mem() -> *const BioMethod;
        pub fn BIO_new(type_: *const BioMethod) -> *mut Bio;
        pub fn BIO_new_mem_buf(buf: *const c_void, len: c_int) -> *mut Bio;
        pub fn BIO_free(a: *mut Bio) -> c_int;
        pub fn BIO_read(b: *mut Bio, data: *mut c_void, dlen: c_int) -> c_int;
        pub fn BIO_write(b: *mut Bio, data: *const c_void, dlen: c_int) -> c_int;

        pub fn PEM_read_bio_X509(
            bp: *mut Bio,
            x: *mut *mut X509,
            cb: PemPasswordCb,
            u: *mut c_void,
        ) -> *mut X509;
        pub fn PEM_write_bio_X509(bp: *mut Bio, x: *const X509) -> c_int;
        pub fn PEM_read_bio_PrivateKey(
            bp: *mut Bio,
            x: *mut *mut EvpPkey,
            cb: PemPasswordCb,
            u: *mut c_void,
        ) -> *mut EvpPkey;
        pub fn PEM_write_bio_PKCS8PrivateKey(
            bp: *mut Bio,
            x: *const EvpPkey,
            enc: *const c_void,
            kstr: *const c_char,
            klen: c_int,
            cb: PemPasswordCb,
            u: *mut c_void,
        ) -> c_int;

        pub fn d2i_PKCS12_bio(bp: *mut Bio, p12: *mut *mut Pkcs12) -> *mut Pkcs12;
        pub fn i2d_PKCS12_bio(bp: *mut Bio, p12: *const Pkcs12) -> c_int;
        pub fn PKCS12_parse(
            p12: *mut Pkcs12,
            pass: *const c_char,
            pkey: *mut *mut EvpPkey,
            cert: *mut *mut X509,
            ca: *mut *mut OpenSslStack,
        ) -> c_int;
        pub fn PKCS12_create(
            pass: *const c_char,
            name: *const c_char,
            pkey: *mut EvpPkey,
            cert: *mut X509,
            ca: *mut OpenSslStack,
            nid_key: c_int,
            nid_cert: c_int,
            iter: c_int,
            mac_iter: c_int,
            keytype: c_int,
        ) -> *mut Pkcs12;
        pub fn PKCS12_free(p12: *mut Pkcs12);

        pub fn OPENSSL_sk_new_null() -> *mut OpenSslStack;
        pub fn OPENSSL_sk_push(st: *mut OpenSslStack, data: *const c_void) -> c_int;
        pub fn OPENSSL_sk_num(st: *const OpenSslStack) -> c_int;
        pub fn OPENSSL_sk_value(st: *const OpenSslStack, i: c_int) -> *mut c_void;
        pub fn OPENSSL_sk_free(st: *mut OpenSslStack);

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
        pub fn SSL_CTX_get_cert_store(ctx: *const SslCtx) -> *mut X509Store;
        pub fn X509_STORE_add_cert(store: *mut X509Store, x: *mut X509) -> c_int;
        pub fn SSL_CTX_add_client_CA(ctx: *mut SslCtx, cacert: *mut X509) -> c_int;
        pub fn SSL_CTX_set_alpn_protos(
            ctx: *mut SslCtx,
            protos: *const c_uchar,
            protos_len: c_uint,
        ) -> c_int;
        pub fn SSL_CTX_set_alpn_select_cb(ctx: *mut SslCtx, cb: AlpnSelectCb, arg: *mut c_void);
        pub fn SSL_CTX_use_certificate(ctx: *mut SslCtx, x: *mut X509) -> c_int;
        pub fn SSL_CTX_use_PrivateKey(ctx: *mut SslCtx, pkey: *mut EvpPkey) -> c_int;
        pub fn SSL_CTX_check_private_key(ctx: *const SslCtx) -> c_int;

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
        pub fn SSL_get1_peer_certificate(ssl: *const Ssl) -> *mut X509;
        pub fn SSL_get0_alpn_selected(
            ssl: *const Ssl,
            data: *mut *const c_uchar,
            len: *mut c_uint,
        );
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

pub(super) struct AlpnServerState {
    pub(super) wire: Vec<u8>,
    pub(super) rejected: AtomicBool,
}

fn next_alpn_proto<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (&len_byte, after_len) = rest.split_first()?;
    let len = usize::from(len_byte);
    if len == 0 {
        return None;
    }
    let proto = after_len.get(..len)?;
    *rest = after_len.get(len..)?;
    Some(proto)
}

fn parse_alpn_wire_list(mut wire: &[u8]) -> Option<Vec<&[u8]>> {
    let mut items = Vec::new();
    while !wire.is_empty() {
        let proto = next_alpn_proto(&mut wire)?;
        items.push(proto);
    }
    Some(items)
}

pub(super) unsafe extern "C" fn alpn_select_callback(
    _ssl: *mut Ssl,
    out: *mut *const c_uchar,
    outlen: *mut c_uchar,
    in_ptr: *const c_uchar,
    inlen: c_uint,
    arg: *mut c_void,
) -> c_int {
    if arg.is_null() || out.is_null() || outlen.is_null() || in_ptr.is_null() || inlen == 0 {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    let state = unsafe { &*(arg as *const AlpnServerState) };
    let client_wire = unsafe { core::slice::from_raw_parts(in_ptr, inlen as usize) };
    let Some(client_list) = parse_alpn_wire_list(client_wire) else {
        state.rejected.store(true, Ordering::Release);
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    };
    let Some(server_list) = parse_alpn_wire_list(&state.wire) else {
        state.rejected.store(true, Ordering::Release);
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    };
    for srv_proto in server_list {
        for &cli_proto in &client_list {
            if srv_proto == cli_proto
                && let Ok(len_u8) = u8::try_from(cli_proto.len())
            {
                unsafe {
                    *out = cli_proto.as_ptr();
                    *outlen = len_u8;
                }
                return SSL_TLSEXT_ERR_OK;
            }
        }
    }
    state.rejected.store(true, Ordering::Release);
    SSL_TLSEXT_ERR_ALERT_FATAL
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
    let peek = unsafe { ffi::ERR_peek_error() };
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

    if peek != 0 && (peek & 0x8000_0000) == 0 {
        let lib = ((peek >> 23) & 0xFF) as u32;
        let reason = (peek & 0x7F_FFFF) as u32;
        if lib == ERR_LIB_SSL {
            return match reason {
                199 | 1116 => SEC_E_NO_CREDENTIALS,
                134 | 1048 => SEC_E_UNTRUSTED_ROOT,
                1045 => SEC_E_CERT_EXPIRED,
                1042..=1044 | 1046 | 1049 => SEC_E_CERT_UNKNOWN,
                235 | 1120 => SEC_E_APPLICATION_PROTOCOL_MISMATCH,
                _ => SEC_E_INVALID_TOKEN,
            };
        }
    }

    SEC_E_INVALID_TOKEN
}

mod cert;
mod session;

pub use cert::{CertificateContext, RootCertStore};
pub use session::TlsSession;
