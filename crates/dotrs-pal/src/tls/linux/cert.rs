use super::{
    Asn1Integer, Bio, EILSEQ, EINVAL, EIO, EvpPkey, EvpPkeyCtx, OpenSslStack, Pkcs12, X509,
    X509Extension, clear_openssl_errors, ffi,
};
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_long, c_void};

const EVP_PKEY_EC: c_int = 408;
const NID_X9_62_PRIME256V1: c_int = 415;
const X509_VERSION_3: c_long = 2;
const MBSTRING_UTF8: c_int = 0x1000;
const MBSTRING_ASC: c_int = 0x1001;
const NID_SUBJECT_ALT_NAME: c_int = 85;
const CERT_NOT_BEFORE_OFFSET_SECS: c_long = -60;
const CERT_NOT_AFTER_OFFSET_SECS: c_long = 86_400;

struct ZeroizeVec(Vec<u8>);

impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(self.0.as_mut_slice());
    }
}

macro_rules! define_ptr_guard {
    ($name:ident, $ty:ty, $free:path) => {
        struct $name(*mut $ty);
        impl Drop for $name {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        $free(self.0);
                    }
                    self.0 = core::ptr::null_mut();
                }
            }
        }
    };
    (movable $name:ident, $ty:ty, $free:path) => {
        define_ptr_guard!($name, $ty, $free);
        impl $name {
            fn into_raw(mut self) -> *mut $ty {
                let ptr = self.0;
                self.0 = core::ptr::null_mut();
                ptr
            }
        }
    };
}

define_ptr_guard!(PkeyCtxGuard, EvpPkeyCtx, ffi::EVP_PKEY_CTX_free);
define_ptr_guard!(movable PkeyGuard, EvpPkey, ffi::EVP_PKEY_free);
define_ptr_guard!(movable X509Guard, X509, ffi::X509_free);
define_ptr_guard!(X509ExtGuard, X509Extension, ffi::X509_EXTENSION_free);
define_ptr_guard!(BioGuard, Bio, ffi::BIO_free);
define_ptr_guard!(Pkcs12Guard, Pkcs12, ffi::PKCS12_free);
define_ptr_guard!(StackShellGuard, OpenSslStack, ffi::OPENSSL_sk_free);

unsafe extern "C" fn no_password_cb(
    _buf: *mut c_char,
    _size: c_int,
    _rwflag: c_int,
    _u: *mut c_void,
) -> c_int {
    0
}

fn new_mem_bio_read(bytes: &[u8]) -> Result<BioGuard, u32> {
    if bytes.is_empty() {
        return Err(EINVAL);
    }
    let len = c_int::try_from(bytes.len()).map_err(|_| EINVAL)?;
    let bio = unsafe { ffi::BIO_new_mem_buf(bytes.as_ptr().cast(), len) };
    if bio.is_null() {
        clear_openssl_errors();
        return Err(EIO);
    }
    Ok(BioGuard(bio))
}

fn new_mem_bio_write() -> Result<BioGuard, u32> {
    let method = unsafe { ffi::BIO_s_mem() };
    if method.is_null() {
        clear_openssl_errors();
        return Err(EIO);
    }
    let bio = unsafe { ffi::BIO_new(method) };
    if bio.is_null() {
        clear_openssl_errors();
        return Err(EIO);
    }
    Ok(BioGuard(bio))
}

fn drain_mem_bio(bio: *mut Bio, secret: bool) -> Result<Vec<u8>, u32> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let Ok(cap) = c_int::try_from(buf.len()) else {
            break;
        };
        let n = unsafe { ffi::BIO_read(bio, buf.as_mut_ptr().cast(), cap) };
        if n <= 0 {
            break;
        }
        let Ok(read_len) = usize::try_from(n) else {
            break;
        };
        if let Some(slice) = buf.get(..read_len) {
            out.extend_from_slice(slice);
        }
    }
    if secret {
        buf.fill(0);
        core::hint::black_box(&mut buf);
    }
    clear_openssl_errors();
    if out.is_empty() {
        return Err(EIO);
    }
    Ok(out)
}

fn is_horizontal_ws(line: &str) -> bool {
    line.bytes().all(|b| b == b' ' || b == b'\t')
}

fn count_pem_blocks(pem: &str, required_label: Option<&str>) -> Result<usize, u32> {
    if pem.is_empty() {
        return Err(EILSEQ);
    }
    let mut count = 0usize;
    let mut current_label: Option<&str> = None;
    let mut has_body = false;

    for raw_line in pem.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.contains('\r') {
            return Err(EILSEQ);
        }
        if current_label.is_none() {
            if is_horizontal_ws(line) {
                continue;
            }
            let Some(rest) = line.strip_prefix("-----BEGIN ") else {
                return Err(EILSEQ);
            };
            let Some(label) = rest.strip_suffix("-----") else {
                return Err(EILSEQ);
            };
            if label.is_empty()
                || label.starts_with(' ')
                || label.ends_with(' ')
                || label.starts_with('-')
                || label.ends_with('-')
            {
                return Err(EILSEQ);
            }
            if let Some(req) = required_label
                && label != req
            {
                return Err(EILSEQ);
            }
            current_label = Some(label);
            has_body = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("-----END ") {
            let Some(end_label) = rest.strip_suffix("-----") else {
                return Err(EILSEQ);
            };
            if Some(end_label) != current_label || !has_body {
                return Err(EILSEQ);
            }
            current_label = None;
            count = count.saturating_add(1);
            continue;
        }
        if line.is_empty() || line.starts_with("-----") {
            return Err(EILSEQ);
        }
        has_body = true;
    }

    if current_label.is_some() || count == 0 {
        return Err(EILSEQ);
    }
    Ok(count)
}

fn to_secret_c_str(s: &str) -> Result<ZeroizeVec, u32> {
    if s.as_bytes().contains(&0) {
        return Err(EINVAL);
    }
    let mut buf = ZeroizeVec(Vec::with_capacity(s.len().saturating_add(1)));
    buf.0.extend_from_slice(s.as_bytes());
    buf.0.push(0);
    Ok(buf)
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

fn read_x509_chain_pem(cert_chain_pem: &str) -> Result<Vec<*mut X509>, u32> {
    let expected_count = count_pem_blocks(cert_chain_pem, Some("CERTIFICATE"))?;
    let bio = new_mem_bio_read(cert_chain_pem.as_bytes())?;
    let mut certs = Vec::with_capacity(expected_count);

    for _ in 0..expected_count {
        let x509 = unsafe {
            ffi::PEM_read_bio_X509(
                bio.0,
                core::ptr::null_mut(),
                Some(no_password_cb),
                core::ptr::null_mut(),
            )
        };
        if x509.is_null() {
            clear_openssl_errors();
            for ptr in certs {
                unsafe {
                    ffi::X509_free(ptr);
                }
            }
            return Err(EILSEQ);
        }
        certs.push(x509);
    }
    let extra = unsafe {
        ffi::PEM_read_bio_X509(
            bio.0,
            core::ptr::null_mut(),
            Some(no_password_cb),
            core::ptr::null_mut(),
        )
    };
    clear_openssl_errors();
    if !extra.is_null() {
        unsafe {
            ffi::X509_free(extra);
        }
        for ptr in certs {
            unsafe {
                ffi::X509_free(ptr);
            }
        }
        return Err(EILSEQ);
    }
    Ok(certs)
}

/// 証明書と秘密鍵の OpenSSL 3.x ハンドルラッパー（Drop で自動解放）
pub struct CertificateContext {
    pub(super) x509: *mut X509,
    pub(super) pkey: *mut EvpPkey,
    pub(super) chain: Vec<*mut X509>,
}

// 生成・読込後の X509 / EVP_PKEY は不変であり、OpenSSL 3.x の SSL_CTX_use_* / X509_up_ref は
// アトミック参照カウントを加算するのみのためスレッド間で安全に共有できる。
unsafe impl Send for CertificateContext {}
unsafe impl Sync for CertificateContext {}

impl CertificateContext {
    /// X.500 識別名（例: `"CN=localhost"`）から自己署名証明書を生成します。
    pub fn create_self_signed(subject_x500: &str) -> Result<Self, u32> {
        let cn = extract_cn(subject_x500)?;
        let cn_len = c_int::try_from(cn.len()).map_err(|_| EINVAL)?;
        let pkey_guard = generate_ec_p256_key()?;

        let x509_raw = unsafe { ffi::X509_new() };
        if x509_raw.is_null() {
            clear_openssl_errors();
            return Err(EIO);
        }
        let cert = Self {
            x509: x509_raw,
            pkey: pkey_guard.into_raw(),
            chain: Vec::new(),
        };

        if unsafe { ffi::X509_set_version(cert.x509, X509_VERSION_3) } != 1 {
            clear_openssl_errors();
            return Err(EIO);
        }

        let serial_ptr: *mut Asn1Integer = unsafe { ffi::X509_get_serialNumber(cert.x509) };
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

        if unsafe { ffi::X509_set_issuer_name(cert.x509, subject) } != 1
            || unsafe { ffi::X509_set_pubkey(cert.x509, cert.pkey) } != 1
        {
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

    /// PEM 形式の証明書チェーンと秘密鍵から証明書バンドルを読み込みます。
    pub fn from_pem(cert_chain_pem: &str, private_key_pem: &str) -> Result<Self, u32> {
        clear_openssl_errors();
        if count_pem_blocks(private_key_pem, None)? != 1 {
            return Err(EILSEQ);
        }
        let mut certs = read_x509_chain_pem(cert_chain_pem)?;
        let Some(&leaf_ptr) = certs.first() else {
            return Err(EILSEQ);
        };
        let rest_chain: Vec<*mut X509> = certs.drain(1..).collect();

        let key_bio = new_mem_bio_read(private_key_pem.as_bytes())?;
        let pkey_raw = unsafe {
            ffi::PEM_read_bio_PrivateKey(
                key_bio.0,
                core::ptr::null_mut(),
                Some(no_password_cb),
                core::ptr::null_mut(),
            )
        };
        if pkey_raw.is_null() {
            clear_openssl_errors();
            unsafe {
                ffi::X509_free(leaf_ptr);
            }
            for ca in rest_chain {
                unsafe {
                    ffi::X509_free(ca);
                }
            }
            return Err(EILSEQ);
        }

        let cert = Self {
            x509: leaf_ptr,
            pkey: pkey_raw,
            chain: rest_chain,
        };
        if unsafe { ffi::X509_check_private_key(cert.x509, cert.pkey) } != 1 {
            clear_openssl_errors();
            return Err(EILSEQ);
        }
        clear_openssl_errors();
        Ok(cert)
    }

    /// PFX (PKCS#12) バイト列とパスワードから証明書バンドルを読み込みます。
    pub fn from_pfx(pfx_bytes: &[u8], password: &str) -> Result<Self, u32> {
        clear_openssl_errors();
        if pfx_bytes.is_empty() {
            return Err(EINVAL);
        }
        let c_pass = to_secret_c_str(password)?;
        let bio = new_mem_bio_read(pfx_bytes)?;
        let p12 = unsafe { ffi::d2i_PKCS12_bio(bio.0, core::ptr::null_mut()) };
        if p12.is_null() {
            clear_openssl_errors();
            return Err(EILSEQ);
        }
        let p12_guard = Pkcs12Guard(p12);

        let mut pkey: *mut EvpPkey = core::ptr::null_mut();
        let mut x509: *mut X509 = core::ptr::null_mut();
        let mut ca_stack: *mut OpenSslStack = core::ptr::null_mut();
        let ok = unsafe {
            ffi::PKCS12_parse(
                p12_guard.0,
                c_pass.0.as_ptr().cast(),
                &mut pkey,
                &mut x509,
                &mut ca_stack,
            )
        };

        let _pkey_guard = PkeyGuard(pkey);
        let _x509_guard = X509Guard(x509);
        let _stack_guard = StackShellGuard(ca_stack);

        let mut chain = Vec::new();
        if !ca_stack.is_null() {
            let num = unsafe { ffi::OPENSSL_sk_num(ca_stack) };
            if num > 0 {
                for i in 0..num {
                    let elem = unsafe { ffi::OPENSSL_sk_value(ca_stack, i) } as *mut X509;
                    if !elem.is_null() {
                        chain.push(elem);
                    }
                }
            }
        }

        if ok != 1 || pkey.is_null() || x509.is_null() {
            clear_openssl_errors();
            for ca in chain {
                unsafe {
                    ffi::X509_free(ca);
                }
            }
            return Err(EILSEQ);
        }

        let cert = Self {
            x509: _x509_guard.into_raw(),
            pkey: _pkey_guard.into_raw(),
            chain,
        };
        if unsafe { ffi::X509_check_private_key(cert.x509, cert.pkey) } != 1 {
            clear_openssl_errors();
            return Err(EILSEQ);
        }
        clear_openssl_errors();
        Ok(cert)
    }

    /// リーフ証明書の公開証明書のみを PEM 文字列としてエクスポートします。
    pub fn to_cert_pem(&self) -> Result<String, u32> {
        clear_openssl_errors();
        if self.x509.is_null() {
            return Err(EINVAL);
        }
        let bio = new_mem_bio_write()?;
        if unsafe { ffi::PEM_write_bio_X509(bio.0, self.x509) } != 1 {
            clear_openssl_errors();
            return Err(EIO);
        }
        let bytes = drain_mem_bio(bio.0, false)?;
        String::from_utf8(bytes).map_err(|_| EILSEQ)
    }

    /// リーフ証明書と PKCS#8 秘密鍵を PEM 文字列ペアとしてエクスポートします。
    pub fn export_pem(&self) -> Result<(String, String), u32> {
        let cert_pem = self.to_cert_pem()?;
        if self.pkey.is_null() {
            return Err(EINVAL);
        }
        let bio = new_mem_bio_write()?;
        let ok = unsafe {
            ffi::PEM_write_bio_PKCS8PrivateKey(
                bio.0,
                self.pkey,
                core::ptr::null(),
                core::ptr::null(),
                0,
                None,
                core::ptr::null_mut(),
            )
        };
        if ok != 1 {
            clear_openssl_errors();
            return Err(EIO);
        }
        let mut key_bytes = ZeroizeVec(drain_mem_bio(bio.0, true)?);
        let raw_vec = core::mem::take(&mut key_bytes.0);
        let key_pem = match String::from_utf8(raw_vec) {
            Ok(s) => s,
            Err(e) => {
                let _guard = ZeroizeVec(e.into_bytes());
                return Err(EILSEQ);
            }
        };
        Ok((cert_pem, key_pem))
    }

    /// 証明書（チェーン含む）と秘密鍵を PFX (PKCS#12) バイト列としてエクスポートします。
    pub fn export_pfx(&self, password: &str) -> Result<Vec<u8>, u32> {
        clear_openssl_errors();
        if self.x509.is_null() || self.pkey.is_null() {
            return Err(EINVAL);
        }
        let c_pass = to_secret_c_str(password)?;
        let stack_guard = if self.chain.is_empty() {
            StackShellGuard(core::ptr::null_mut())
        } else {
            let st = unsafe { ffi::OPENSSL_sk_new_null() };
            if st.is_null() {
                clear_openssl_errors();
                return Err(EIO);
            }
            let guard = StackShellGuard(st);
            for &ca in &self.chain {
                if unsafe { ffi::OPENSSL_sk_push(guard.0, ca.cast()) } <= 0 {
                    clear_openssl_errors();
                    return Err(EIO);
                }
            }
            guard
        };

        let p12 = unsafe {
            ffi::PKCS12_create(
                c_pass.0.as_ptr().cast(),
                core::ptr::null(),
                self.pkey,
                self.x509,
                stack_guard.0,
                0,
                0,
                0,
                0,
                0,
            )
        };
        if p12.is_null() {
            clear_openssl_errors();
            return Err(EIO);
        }
        let p12_guard = Pkcs12Guard(p12);
        let bio = new_mem_bio_write()?;
        if unsafe { ffi::i2d_PKCS12_bio(bio.0, p12_guard.0) } != 1 {
            clear_openssl_errors();
            return Err(EIO);
        }
        drain_mem_bio(bio.0, false)
    }
}

impl Drop for CertificateContext {
    fn drop(&mut self) {
        for ca in self.chain.drain(..) {
            if !ca.is_null() {
                unsafe {
                    ffi::X509_free(ca);
                }
            }
        }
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

/// カスタム信頼ルート CA 証明書群を保持するストア（Step 12-05 連携用骨格）
pub struct RootCertStore {
    certs: Vec<*mut X509>,
}

unsafe impl Send for RootCertStore {}
unsafe impl Sync for RootCertStore {}

impl RootCertStore {
    pub fn new() -> Result<Self, u32> {
        Ok(Self { certs: Vec::new() })
    }

    pub fn add_pem(&mut self, pem: &str) -> Result<(), u32> {
        clear_openssl_errors();
        let mut parsed = read_x509_chain_pem(pem)?;
        self.certs.append(&mut parsed);
        Ok(())
    }

    pub const fn len(&self) -> usize {
        self.certs.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    pub fn try_clone(&self) -> Result<Self, u32> {
        let mut cloned = Vec::with_capacity(self.certs.len());
        for &cert in &self.certs {
            if cert.is_null() {
                continue;
            }
            if unsafe { ffi::X509_up_ref(cert) } != 1 {
                clear_openssl_errors();
                for ptr in cloned {
                    unsafe {
                        ffi::X509_free(ptr);
                    }
                }
                return Err(EIO);
            }
            cloned.push(cert);
        }
        Ok(Self { certs: cloned })
    }

    pub(super) fn certs(&self) -> &[*mut X509] {
        &self.certs
    }
}

impl Drop for RootCertStore {
    fn drop(&mut self) {
        for cert in self.certs.drain(..) {
            if !cert.is_null() {
                unsafe {
                    ffi::X509_free(cert);
                }
            }
        }
    }
}
