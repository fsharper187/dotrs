use super::key::{
    NCryptHandleGuard, NamedKspContainerGuard, attach_ncrypt_key, create_temp_named_schannel_key,
    export_pkcs8_der_from_cert, import_private_key_der, open_ephemeral_ksp,
    set_export_policy_and_finalize,
};
use super::pem::{ZeroizeU16Vec, decode_pem_blocks, encode_pem_block};
use super::{
    AUTHTYPE_CLIENT, AUTHTYPE_SERVER, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
    CERT_CHAIN_ENGINE_CONFIG, CERT_CHAIN_PARA, CERT_CHAIN_POLICY_PARA, CERT_CHAIN_POLICY_SSL,
    CERT_CHAIN_POLICY_STATUS, CERT_CONTEXT, CERT_CREATE_SELFSIGN_NO_KEY_INFO, CERT_E_CHAINING,
    CERT_E_CN_NO_MATCH, CERT_E_EXPIRED, CERT_E_INVALID_NAME, CERT_E_UNTRUSTEDROOT,
    CERT_ENHKEY_USAGE, CERT_KEY_CONTEXT_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID,
    CERT_NCRYPT_KEY_HANDLE_PROP_ID, CERT_STORE_ADD_ALWAYS, CERT_STORE_PROV_MEMORY,
    CERT_USAGE_MATCH, CERT_X500_NAME_STR, CRYPT_ALGORITHM_IDENTIFIER, CRYPT_E_BAD_ENCODE,
    CRYPT_E_NOT_FOUND, CRYPT_EXPORTABLE, CRYPT_KEY_PROV_INFO, CRYPTOAPI_BLOB,
    CertAddEncodedCertificateToStore, CertCloseStore, CertCreateCertificateChainEngine,
    CertCreateSelfSignCertificate, CertDuplicateCertificateContext, CertDuplicateStore,
    CertEnumCertificatesInStore, CertFreeCertificateChain, CertFreeCertificateChainEngine,
    CertFreeCertificateContext, CertGetCertificateChain, CertGetCertificateContextProperty,
    CertOpenStore, CertSetCertificateContextProperty, CertStrToNameW,
    CertVerifyCertificateChainPolicy, ECDSA_P256_W, ERROR_INVALID_PARAMETER, EXPORT_PRIVATE_KEYS,
    MS_KEY_STORAGE_PROVIDER_W, NCryptCreatePersistedKey, NTE_FAIL, PFXExportCertStoreEx,
    PFXImportCertStore, PKCS12_NO_PERSIST_KEY, PKCS12_PREFER_CNG_KSP,
    REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY, SSL_EXTRA_CERT_CHAIN_POLICY_PARA, USAGE_MATCH_TYPE_AND,
    X509_ASN_ENCODING, last_win32_error, to_wide_null,
};
use crate::tls::{
    SEC_E_CERT_EXPIRED, SEC_E_CERT_UNKNOWN, SEC_E_ISSUING_CA_UNTRUSTED, SEC_E_UNTRUSTED_ROOT,
    SEC_E_WRONG_PRINCIPAL, SecurityStatus,
};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::{c_char, c_void};
use core::mem::size_of;

const OID_ECDSA_SHA256_CSTR: &[u8] = b"1.2.840.10045.4.3.2\0";

pub(super) struct CertStoreGuard(pub(super) *mut c_void);

impl CertStoreGuard {
    pub(super) fn into_raw(mut self) -> *mut c_void {
        core::mem::replace(&mut self.0, core::ptr::null_mut())
    }
}

impl Drop for CertStoreGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CertCloseStore(self.0, 0) };
            self.0 = core::ptr::null_mut();
        }
    }
}

pub(super) struct CertContextGuard(pub(super) *const c_void);

impl CertContextGuard {
    pub(super) fn into_raw(mut self) -> *const c_void {
        core::mem::replace(&mut self.0, core::ptr::null())
    }
}

impl Drop for CertContextGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CertFreeCertificateContext(self.0) };
            self.0 = core::ptr::null();
        }
    }
}

fn open_memory_store() -> Result<CertStoreGuard, u32> {
    let store = unsafe { CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, core::ptr::null()) };
    if store.is_null() {
        Err(last_win32_error())
    } else {
        Ok(CertStoreGuard(store))
    }
}

fn cert_has_private_key_prop(cert_ptr: *const c_void) -> bool {
    for prop_id in [
        CERT_NCRYPT_KEY_HANDLE_PROP_ID,
        CERT_KEY_CONTEXT_PROP_ID,
        CERT_KEY_PROV_INFO_PROP_ID,
    ] {
        let mut size: u32 = 0;
        if unsafe {
            CertGetCertificateContextProperty(cert_ptr, prop_id, core::ptr::null_mut(), &mut size)
        } != 0
        {
            return true;
        }
    }
    false
}

/// Windows SChannel 用に一時名前付き KSP コンテナと証明書コンテキストを束ねる RAII ガード
pub(super) struct SchannelBinding {
    pub(super) cert_ptr: *const c_void,
    store: *mut c_void,
    _named_key: NamedKspContainerGuard,
}

unsafe impl Send for SchannelBinding {}
unsafe impl Sync for SchannelBinding {}

impl Drop for SchannelBinding {
    fn drop(&mut self) {
        if !self.cert_ptr.is_null() {
            unsafe {
                CertFreeCertificateContext(self.cert_ptr);
            }
            self.cert_ptr = core::ptr::null();
        }
        if !self.store.is_null() {
            unsafe {
                CertCloseStore(self.store, 0);
            }
            self.store = core::ptr::null_mut();
        }
    }
}

/// 証明書と秘密鍵の OS ハンドルラッパー（Drop で自動解放）
pub struct CertificateContext {
    pub(super) ptr: *const c_void,
    store: *mut c_void,
    schannel_slot: crate::Mutex<Option<Arc<SchannelBinding>>>,
}

unsafe impl Send for CertificateContext {}
unsafe impl Sync for CertificateContext {}

impl CertificateContext {
    /// X.500 識別名（例: `"CN=localhost"`）から完全エフェメラル自己署名証明書を生成します。
    pub fn create_self_signed(subject_x500: &str) -> Result<Self, u32> {
        if subject_x500.trim().is_empty() {
            return Err(ERROR_INVALID_PARAMETER);
        }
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
            return Err(last_win32_error());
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
            return Err(last_win32_error());
        }

        let prov = open_ephemeral_ksp()?;
        let mut h_key: usize = 0;
        let st_gen = unsafe {
            NCryptCreatePersistedKey(
                prov.0,
                &mut h_key,
                ECDSA_P256_W.as_ptr(),
                core::ptr::null(),
                0,
                0,
            )
        };
        if st_gen != 0 || h_key == 0 {
            return Err(if st_gen != 0 { st_gen as u32 } else { NTE_FAIL });
        }
        let key_guard = NCryptHandleGuard(h_key);
        set_export_policy_and_finalize(key_guard.0)?;

        let blob = CRYPTOAPI_BLOB {
            cbData: encoded_len,
            pbData: encoded.as_mut_ptr(),
        };
        let sig_alg = CRYPT_ALGORITHM_IDENTIFIER {
            pszObjId: OID_ECDSA_SHA256_CSTR.as_ptr() as *mut c_char,
            Parameters: CRYPTOAPI_BLOB {
                cbData: 0,
                pbData: core::ptr::null_mut(),
            },
        };
        let temp_ptr = unsafe {
            CertCreateSelfSignCertificate(
                key_guard.0,
                &blob,
                CERT_CREATE_SELFSIGN_NO_KEY_INFO,
                core::ptr::null(),
                &sig_alg,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
            )
        };
        if temp_ptr.is_null() {
            return Err(last_win32_error());
        }
        let temp_guard = CertContextGuard(temp_ptr);
        let temp_ctx = unsafe { &*(temp_guard.0 as *const CERT_CONTEXT) };
        let store_guard = open_memory_store()?;
        let mut stored_ptr: *const c_void = core::ptr::null();
        let ok_add = unsafe {
            CertAddEncodedCertificateToStore(
                store_guard.0,
                X509_ASN_ENCODING,
                temp_ctx.pbCertEncoded,
                temp_ctx.cbCertEncoded,
                CERT_STORE_ADD_ALWAYS,
                &mut stored_ptr,
            )
        };
        if ok_add == 0 || stored_ptr.is_null() {
            return Err(last_win32_error());
        }
        let leaf_guard = CertContextGuard(stored_ptr);
        attach_ncrypt_key(leaf_guard.0, key_guard)?;

        Ok(Self {
            ptr: leaf_guard.into_raw(),
            store: store_guard.into_raw(),
            schannel_slot: crate::Mutex::new(None),
        })
    }

    /// PEM 形式の証明書チェーンと秘密鍵から証明書バンドルを読み込みます。
    pub fn from_pem(cert_chain_pem: &str, private_key_pem: &str) -> Result<Self, u32> {
        let cert_blocks = decode_pem_blocks(cert_chain_pem, Some("CERTIFICATE"))?;
        let mut key_blocks = decode_pem_blocks(private_key_pem, None)?;
        if key_blocks.len() != 1 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        let Some((key_label, key_der)) = key_blocks.pop() else {
            return Err(CRYPT_E_BAD_ENCODE);
        };
        if key_label == "ENCRYPTED PRIVATE KEY" {
            return Err(CRYPT_E_BAD_ENCODE);
        }

        let store_guard = open_memory_store()?;
        let mut leaf_guard: Option<CertContextGuard> = None;
        for (idx, (_label, cert_der)) in cert_blocks.iter().enumerate() {
            let cb_der = u32::try_from(cert_der.0.len()).map_err(|_| CRYPT_E_BAD_ENCODE)?;
            let mut out_ptr: *const c_void = core::ptr::null();
            let ok = unsafe {
                CertAddEncodedCertificateToStore(
                    store_guard.0,
                    X509_ASN_ENCODING,
                    cert_der.0.as_ptr(),
                    cb_der,
                    CERT_STORE_ADD_ALWAYS,
                    &mut out_ptr,
                )
            };
            if ok == 0 || out_ptr.is_null() {
                return Err(last_win32_error());
            }
            let ctx_guard = CertContextGuard(out_ptr);
            if idx == 0 {
                leaf_guard = Some(ctx_guard);
            }
        }
        let leaf = leaf_guard.ok_or(CRYPT_E_BAD_ENCODE)?;

        let prov = open_ephemeral_ksp()?;
        let key_guard = import_private_key_der(prov.0, &key_label, &key_der.0, leaf.0)?;
        attach_ncrypt_key(leaf.0, key_guard)?;

        Ok(Self {
            ptr: leaf.into_raw(),
            store: store_guard.into_raw(),
            schannel_slot: crate::Mutex::new(None),
        })
    }

    /// PFX (PKCS#12) バイト列とパスワードから証明書バンドルを読み込みます。
    pub fn from_pfx(pfx_bytes: &[u8], password: &str) -> Result<Self, u32> {
        if pfx_bytes.is_empty() {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let cb_pfx = u32::try_from(pfx_bytes.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
        let wide_pass = ZeroizeU16Vec(to_wide_null(password)?);
        let mut blob = CRYPTOAPI_BLOB {
            cbData: cb_pfx,
            pbData: pfx_bytes.as_ptr() as *mut u8,
        };
        let flags = CRYPT_EXPORTABLE | PKCS12_PREFER_CNG_KSP | PKCS12_NO_PERSIST_KEY;
        let mut store = unsafe { PFXImportCertStore(&mut blob, wide_pass.0.as_ptr(), flags) };
        if store.is_null() && password.is_empty() {
            store = unsafe { PFXImportCertStore(&mut blob, core::ptr::null(), flags) };
        }
        if store.is_null() {
            return Err(last_win32_error());
        }
        let store_guard = CertStoreGuard(store);

        let mut prev: *const c_void = core::ptr::null();
        let mut found: Option<CertContextGuard> = None;
        loop {
            let cur = unsafe { CertEnumCertificatesInStore(store_guard.0, prev) };
            if cur.is_null() {
                break;
            }
            if cert_has_private_key_prop(cur) {
                let dup = unsafe { CertDuplicateCertificateContext(cur) };
                let _ = unsafe { CertFreeCertificateContext(cur) };
                if dup.is_null() {
                    return Err(last_win32_error());
                }
                found = Some(CertContextGuard(dup));
                break;
            }
            prev = cur;
        }
        let leaf = found.ok_or(CRYPT_E_NOT_FOUND)?;
        Ok(Self {
            ptr: leaf.into_raw(),
            store: store_guard.into_raw(),
            schannel_slot: crate::Mutex::new(None),
        })
    }

    /// リーフ証明書の公開証明書のみを PEM 文字列としてエクスポートします。
    pub fn to_cert_pem(&self) -> Result<String, u32> {
        if self.ptr.is_null() {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let ctx = unsafe { &*(self.ptr as *const CERT_CONTEXT) };
        if ctx.pbCertEncoded.is_null() || ctx.cbCertEncoded == 0 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        let der =
            unsafe { core::slice::from_raw_parts(ctx.pbCertEncoded, ctx.cbCertEncoded as usize) };
        Ok(encode_pem_block("CERTIFICATE", der))
    }

    /// リーフ証明書と PKCS#8 秘密鍵を PEM 文字列ペアとしてエクスポートします。
    pub fn export_pem(&self) -> Result<(String, String), u32> {
        let cert_pem = self.to_cert_pem()?;
        let key_der = export_pkcs8_der_from_cert(self.ptr)?;
        let key_pem = encode_pem_block("PRIVATE KEY", &key_der.0);
        Ok((cert_pem, key_pem))
    }

    /// 証明書（チェーン含む）と秘密鍵を PFX (PKCS#12) バイト列としてエクスポートします。
    pub fn export_pfx(&self, password: &str) -> Result<Vec<u8>, u32> {
        if self.store.is_null() {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let wide_pass = ZeroizeU16Vec(to_wide_null(password)?);
        let flags = EXPORT_PRIVATE_KEYS | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY;
        let mut blob = CRYPTOAPI_BLOB {
            cbData: 0,
            pbData: core::ptr::null_mut(),
        };
        let ok1 = unsafe {
            PFXExportCertStoreEx(
                self.store,
                &mut blob,
                wide_pass.0.as_ptr(),
                core::ptr::null_mut(),
                flags,
            )
        };
        if ok1 == 0 || blob.cbData == 0 {
            return Err(last_win32_error());
        }
        let mut out = alloc::vec![0u8; blob.cbData as usize];
        blob.pbData = out.as_mut_ptr();
        let ok2 = unsafe {
            PFXExportCertStoreEx(
                self.store,
                &mut blob,
                wide_pass.0.as_ptr(),
                core::ptr::null_mut(),
                flags,
            )
        };
        if ok2 == 0 {
            return Err(last_win32_error());
        }
        out.truncate(blob.cbData as usize);
        Ok(out)
    }

    /// SChannel がエフェメラル鍵を開けない場合に備え、自動削除付きの一時名前付き KSP バインドを遅延生成・共有します。
    pub(super) fn acquire_schannel_binding(&self) -> Result<Arc<SchannelBinding>, u32> {
        let mut guard = self.schannel_slot.lock();
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }

        let pkcs8_der = export_pkcs8_der_from_cert(self.ptr)?;
        let container = create_temp_named_schannel_key(&pkcs8_der.0, self.ptr)?;

        let leaf_ctx = unsafe { &*(self.ptr as *const CERT_CONTEXT) };
        if leaf_ctx.pbCertEncoded.is_null() || leaf_ctx.cbCertEncoded == 0 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        let leaf_der = unsafe {
            core::slice::from_raw_parts(leaf_ctx.pbCertEncoded, leaf_ctx.cbCertEncoded as usize)
        };

        let store_guard = open_memory_store()?;
        let mut schannel_leaf_ptr: *const c_void = core::ptr::null();
        let ok_leaf = unsafe {
            CertAddEncodedCertificateToStore(
                store_guard.0,
                X509_ASN_ENCODING,
                leaf_ctx.pbCertEncoded,
                leaf_ctx.cbCertEncoded,
                CERT_STORE_ADD_ALWAYS,
                &mut schannel_leaf_ptr,
            )
        };
        if ok_leaf == 0 || schannel_leaf_ptr.is_null() {
            return Err(last_win32_error());
        }
        let schannel_leaf = CertContextGuard(schannel_leaf_ptr);

        if !self.store.is_null() {
            let mut prev: *const c_void = core::ptr::null();
            loop {
                let cur = unsafe { CertEnumCertificatesInStore(self.store, prev) };
                if cur.is_null() {
                    break;
                }
                let cur_ctx = unsafe { &*(cur as *const CERT_CONTEXT) };
                if !cur_ctx.pbCertEncoded.is_null() && cur_ctx.cbCertEncoded > 0 {
                    let cur_der = unsafe {
                        core::slice::from_raw_parts(
                            cur_ctx.pbCertEncoded,
                            cur_ctx.cbCertEncoded as usize,
                        )
                    };
                    if cur_der != leaf_der {
                        let _ = unsafe {
                            CertAddEncodedCertificateToStore(
                                store_guard.0,
                                X509_ASN_ENCODING,
                                cur_ctx.pbCertEncoded,
                                cur_ctx.cbCertEncoded,
                                CERT_STORE_ADD_ALWAYS,
                                core::ptr::null_mut(),
                            )
                        };
                    }
                }
                prev = cur;
            }
        }

        let prov_info = CRYPT_KEY_PROV_INFO {
            pwszContainerName: container.name_ptr(),
            pwszProvName: MS_KEY_STORAGE_PROVIDER_W.as_ptr(),
            dwProvType: 0,
            dwFlags: 0,
            cProvParam: 0,
            rgProvParam: core::ptr::null_mut(),
            dwKeySpec: 0,
        };
        let ok_prop = unsafe {
            CertSetCertificateContextProperty(
                schannel_leaf.0,
                CERT_KEY_PROV_INFO_PROP_ID,
                0,
                (&prov_info as *const CRYPT_KEY_PROV_INFO).cast(),
            )
        };
        if ok_prop == 0 {
            return Err(last_win32_error());
        }

        let arc = Arc::new(SchannelBinding {
            cert_ptr: schannel_leaf.into_raw(),
            store: store_guard.into_raw(),
            _named_key: container,
        });
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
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
        if !self.store.is_null() {
            unsafe {
                CertCloseStore(self.store, 0);
            }
            self.store = core::ptr::null_mut();
        }
    }
}

/// カスタム信頼ルート CA 証明書群を保持するストア（Step 12-05 連携用骨格）
pub struct RootCertStore {
    store: *mut c_void,
    count: usize,
}

unsafe impl Send for RootCertStore {}
unsafe impl Sync for RootCertStore {}

impl RootCertStore {
    pub fn new() -> Result<Self, u32> {
        let store_guard = open_memory_store()?;
        Ok(Self {
            store: store_guard.into_raw(),
            count: 0,
        })
    }

    pub fn add_pem(&mut self, pem: &str) -> Result<(), u32> {
        let blocks = decode_pem_blocks(pem, Some("CERTIFICATE"))?;
        for (_label, der) in blocks {
            let cb_der = u32::try_from(der.0.len()).map_err(|_| CRYPT_E_BAD_ENCODE)?;
            let ok = unsafe {
                CertAddEncodedCertificateToStore(
                    self.store,
                    X509_ASN_ENCODING,
                    der.0.as_ptr(),
                    cb_der,
                    CERT_STORE_ADD_ALWAYS,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(last_win32_error());
            }
            self.count = self.count.saturating_add(1);
        }
        Ok(())
    }

    pub const fn len(&self) -> usize {
        self.count
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn try_clone(&self) -> Result<Self, u32> {
        let store_guard = open_memory_store()?;
        let mut count = 0usize;
        if !self.store.is_null() {
            let mut prev: *const c_void = core::ptr::null();
            loop {
                let cur = unsafe { CertEnumCertificatesInStore(self.store, prev) };
                if cur.is_null() {
                    break;
                }
                let ctx = unsafe { &*(cur as *const CERT_CONTEXT) };
                if !ctx.pbCertEncoded.is_null() && ctx.cbCertEncoded > 0 {
                    let ok = unsafe {
                        CertAddEncodedCertificateToStore(
                            store_guard.0,
                            X509_ASN_ENCODING,
                            ctx.pbCertEncoded,
                            ctx.cbCertEncoded,
                            CERT_STORE_ADD_ALWAYS,
                            core::ptr::null_mut(),
                        )
                    };
                    if ok == 0 {
                        let err = last_win32_error();
                        unsafe {
                            CertFreeCertificateContext(cur);
                        }
                        return Err(err);
                    }
                    count = count.saturating_add(1);
                }
                prev = cur;
            }
        }
        Ok(Self {
            store: store_guard.into_raw(),
            count,
        })
    }

    pub(super) fn duplicate_store_handle(&self) -> Result<CertStoreGuard, u32> {
        if self.store.is_null() {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let dup = unsafe { CertDuplicateStore(self.store) };
        if dup.is_null() {
            return Err(last_win32_error());
        }
        Ok(CertStoreGuard(dup))
    }
}

impl Drop for RootCertStore {
    fn drop(&mut self) {
        if !self.store.is_null() {
            unsafe { CertCloseStore(self.store, 0) };
            self.store = core::ptr::null_mut();
        }
    }
}

struct ChainEngineGuard(*mut c_void);

impl Drop for ChainEngineGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CertFreeCertificateChainEngine(self.0) };
            self.0 = core::ptr::null_mut();
        }
    }
}

struct CertChainGuard(*const c_void);

impl Drop for CertChainGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CertFreeCertificateChain(self.0) };
            self.0 = core::ptr::null();
        }
    }
}

fn map_chain_policy_error(dw_error: u32) -> SecurityStatus {
    match dw_error {
        CERT_E_CN_NO_MATCH | CERT_E_INVALID_NAME => SEC_E_WRONG_PRINCIPAL,
        CERT_E_EXPIRED => SEC_E_CERT_EXPIRED,
        CERT_E_UNTRUSTEDROOT => SEC_E_UNTRUSTED_ROOT,
        CERT_E_CHAINING => SEC_E_ISSUING_CA_UNTRUSTED,
        _ => SEC_E_CERT_UNKNOWN,
    }
}

fn create_exclusive_chain_engine(
    root_store: *mut c_void,
) -> Result<ChainEngineGuard, SecurityStatus> {
    let config = CERT_CHAIN_ENGINE_CONFIG {
        cbSize: size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32,
        hRestrictedRoot: core::ptr::null_mut(),
        hRestrictedTrust: core::ptr::null_mut(),
        hRestrictedOther: core::ptr::null_mut(),
        cAdditionalStore: 0,
        rghAdditionalStore: core::ptr::null_mut(),
        dwFlags: CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
        dwUrlRetrievalTimeout: 0,
        MaximumCachedCertificates: 0,
        CycleDetectionModulus: 0,
        hExclusiveRoot: root_store,
        hExclusiveTrustedPeople: core::ptr::null_mut(),
        dwExclusiveFlags: 0,
    };
    let mut engine: *mut c_void = core::ptr::null_mut();
    let ok = unsafe { CertCreateCertificateChainEngine(&config, &mut engine) };
    if ok == 0 || engine.is_null() {
        return Err(SEC_E_UNTRUSTED_ROOT);
    }
    Ok(ChainEngineGuard(engine))
}

fn verify_chain_with_engine(
    engine: *mut c_void,
    remote_cert: *const c_void,
    auth_type: u32,
    server_name_w: Option<&[u16]>,
) -> Result<(), SecurityStatus> {
    if remote_cert.is_null() {
        return Err(SEC_E_UNTRUSTED_ROOT);
    }
    let cert_ctx = unsafe { &*(remote_cert as *const CERT_CONTEXT) };
    let chain_para = CERT_CHAIN_PARA {
        cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
        RequestedUsage: CERT_USAGE_MATCH {
            dwType: USAGE_MATCH_TYPE_AND,
            Usage: CERT_ENHKEY_USAGE {
                cUsageIdentifier: 0,
                rgpszUsageIdentifier: core::ptr::null_mut(),
            },
        },
    };
    let mut chain_ptr: *const c_void = core::ptr::null();
    let ok_chain = unsafe {
        CertGetCertificateChain(
            engine,
            remote_cert,
            core::ptr::null(),
            cert_ctx.hCertStore,
            &chain_para,
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
            core::ptr::null_mut(),
            &mut chain_ptr,
        )
    };
    if ok_chain == 0 || chain_ptr.is_null() {
        return Err(SEC_E_UNTRUSTED_ROOT);
    }
    let _chain_guard = CertChainGuard(chain_ptr);

    let mut ssl_extra = SSL_EXTRA_CERT_CHAIN_POLICY_PARA {
        cbSize: size_of::<SSL_EXTRA_CERT_CHAIN_POLICY_PARA>() as u32,
        dwAuthType: auth_type,
        fdwChecks: 0,
        pwszServerName: server_name_w.map_or(core::ptr::null_mut(), |w| w.as_ptr() as *mut u16),
    };
    let policy_para = CERT_CHAIN_POLICY_PARA {
        cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
        dwFlags: 0,
        pvExtraPolicyPara: (&mut ssl_extra as *mut SSL_EXTRA_CERT_CHAIN_POLICY_PARA).cast(),
    };
    let mut policy_status = CERT_CHAIN_POLICY_STATUS {
        cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
        ..Default::default()
    };
    let ok_policy = unsafe {
        CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_SSL,
            chain_ptr,
            &policy_para,
            &mut policy_status,
        )
    };
    if ok_policy == 0 {
        return Err(SEC_E_CERT_UNKNOWN);
    }
    if policy_status.dwError != 0 {
        return Err(map_chain_policy_error(policy_status.dwError));
    }
    Ok(())
}

pub(super) fn verify_server_cert_with_roots(
    remote_cert: *const c_void,
    custom_store: *mut c_void,
    server_name_w: &[u16],
) -> Result<(), SecurityStatus> {
    let engine = create_exclusive_chain_engine(custom_store)?;
    match verify_chain_with_engine(engine.0, remote_cert, AUTHTYPE_SERVER, Some(server_name_w)) {
        Ok(()) => Ok(()),
        Err(SEC_E_UNTRUSTED_ROOT | SEC_E_ISSUING_CA_UNTRUSTED) => verify_chain_with_engine(
            core::ptr::null_mut(),
            remote_cert,
            AUTHTYPE_SERVER,
            Some(server_name_w),
        ),
        Err(e) => Err(e),
    }
}

pub(super) fn verify_client_cert(
    remote_cert: *const c_void,
    client_ca_store: Option<*mut c_void>,
) -> Result<(), SecurityStatus> {
    match client_ca_store {
        Some(store) => {
            let engine = create_exclusive_chain_engine(store)?;
            verify_chain_with_engine(engine.0, remote_cert, AUTHTYPE_CLIENT, None)
        }
        None => verify_chain_with_engine(core::ptr::null_mut(), remote_cert, AUTHTYPE_CLIENT, None),
    }
}
