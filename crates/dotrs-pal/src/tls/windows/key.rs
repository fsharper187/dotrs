use super::pem::{
    DerSlice, EcCurveKind, OID_EC_PUBLIC_KEY_DER, OID_RSA_ENCRYPTION_DER, TAG_CTX_CONSTRUCTED_0,
    TAG_CTX_CONSTRUCTED_1, TAG_OBJECT_IDENTIFIER, TAG_OCTET_STRING, ZeroizeU16Vec, ZeroizeVec,
};
use super::{
    BCRYPT_ECCKEY_BLOB, BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCryptDestroyKey,
    BCryptVerifySignature, CAPIPRIVATEBLOB_W, CERT_CONTEXT, CERT_KEY_CONTEXT,
    CERT_KEY_CONTEXT_PROP_ID, CERT_NCRYPT_KEY_SPEC, CERT_PUBLIC_KEY_INFO,
    CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_SILENT_FLAG, CRYPT_DECODE_ALLOC_FLAG,
    CRYPT_E_BAD_ENCODE, CertGetCertificateContextProperty, CertSetCertificateContextProperty,
    CryptAcquireCertificatePrivateKey, CryptDecodeObjectEx, CryptImportPublicKeyInfoEx2,
    ECCPRIVATEBLOB_W, ENCODING_BOTH, ERROR_INVALID_PARAMETER, EXPORT_POLICY_W, LocalFree,
    MS_KEY_STORAGE_PROVIDER_W, NCRYPT_ALLOW_EXPORT_FLAG, NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG,
    NCRYPT_DO_NOT_FINALIZE_FLAG, NCRYPT_SILENT_FLAG, NCRYPTBUFFER_PKCS_ALG_OID,
    NCRYPTBUFFER_PKCS_ALG_PARAM, NCRYPTBUFFER_PKCS_KEY_NAME, NCRYPTBUFFER_PKCS_SECRET,
    NCRYPTBUFFER_VERSION, NCryptBuffer, NCryptBufferDesc, NCryptDeleteKey, NCryptExportKey,
    NCryptFinalizeKey, NCryptFreeObject, NCryptImportKey, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty, NCryptSignHash, NTE_BAD_KEY, NTE_FAIL, PKCS_RSA_PRIVATE_KEY,
    PKCS8_PRIVATEKEY_W, Pkcs12PbeParamsWithSalt, SHA256_W, X509_ASN_ENCODING, last_win32_error,
};
use alloc::vec::Vec;
use core::ffi::{CStr, c_void};
use core::mem::size_of;

const OID_RSA_ENCRYPTION_STR: &str = "1.2.840.113549.1.1.1";
const OID_PBE_SHA1_3DES_CSTR: &[u8] = b"1.2.840.113549.1.12.1.3\0";

pub(super) struct NCryptHandleGuard(pub(super) usize);

impl NCryptHandleGuard {
    pub(super) fn into_raw(mut self) -> usize {
        let h = self.0;
        self.0 = 0;
        h
    }
}

impl Drop for NCryptHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                NCryptFreeObject(self.0);
            }
            self.0 = 0;
        }
    }
}

pub(super) struct NamedKspContainerGuard(Vec<u16>);

impl NamedKspContainerGuard {
    pub(super) fn name_ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }
}

impl Drop for NamedKspContainerGuard {
    fn drop(&mut self) {
        if !self.0.is_empty()
            && let Ok(prov) = open_ephemeral_ksp()
        {
            let mut h_key: usize = 0;
            if unsafe { NCryptOpenKey(prov.0, &mut h_key, self.0.as_ptr(), 0, NCRYPT_SILENT_FLAG) }
                == 0
                && h_key != 0
                && unsafe { NCryptDeleteKey(h_key, NCRYPT_SILENT_FLAG) } != 0
            {
                unsafe {
                    NCryptFreeObject(h_key);
                }
            }
        }
        self.0.clear();
    }
}

struct AcquiredKeyGuard {
    handle: usize,
    caller_free: bool,
}

impl Drop for AcquiredKeyGuard {
    fn drop(&mut self) {
        if self.caller_free && self.handle != 0 {
            unsafe {
                NCryptFreeObject(self.handle);
            }
            self.handle = 0;
        }
    }
}

struct BCryptKeyGuard(*mut c_void);

impl Drop for BCryptKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                BCryptDestroyKey(self.0);
            }
            self.0 = core::ptr::null_mut();
        }
    }
}

struct LocalSecretGuard {
    ptr: *mut u8,
    len: usize,
}

impl Drop for LocalSecretGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            if self.len > 0 {
                let slice = unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) };
                slice.fill(0);
                core::hint::black_box(slice);
            }
            unsafe {
                LocalFree(self.ptr.cast());
            }
            self.ptr = core::ptr::null_mut();
        }
    }
}

pub(super) fn open_ephemeral_ksp() -> Result<NCryptHandleGuard, u32> {
    let mut h_prov: usize = 0;
    let status =
        unsafe { NCryptOpenStorageProvider(&mut h_prov, MS_KEY_STORAGE_PROVIDER_W.as_ptr(), 0) };
    if status != 0 || h_prov == 0 {
        return Err(if status != 0 { status as u32 } else { NTE_FAIL });
    }
    Ok(NCryptHandleGuard(h_prov))
}

pub(super) fn set_export_policy_and_finalize(h_key: usize) -> Result<(), u32> {
    let policy = (NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG).to_le_bytes();
    let st_prop = unsafe {
        NCryptSetProperty(
            h_key,
            EXPORT_POLICY_W.as_ptr(),
            policy.as_ptr(),
            policy.len() as u32,
            0,
        )
    };
    if st_prop != 0 {
        return Err(st_prop as u32);
    }
    let st_fin = unsafe { NCryptFinalizeKey(h_key, 0) };
    if st_fin != 0 {
        return Err(st_fin as u32);
    }
    Ok(())
}

fn import_ncrypt_key(
    h_prov: usize,
    blob_type: &[u16],
    param_desc: Option<&NCryptBufferDesc>,
    data: &[u8],
    allow_export: bool,
) -> Result<NCryptHandleGuard, u32> {
    let mut h_key: usize = 0;
    let desc_ptr = param_desc.map_or(core::ptr::null(), |d| d as *const NCryptBufferDesc);
    let cb_data = u32::try_from(data.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
    let status = unsafe {
        NCryptImportKey(
            h_prov,
            0,
            blob_type.as_ptr(),
            desc_ptr,
            &mut h_key,
            data.as_ptr(),
            cb_data,
            NCRYPT_DO_NOT_FINALIZE_FLAG,
        )
    };
    if status != 0 || h_key == 0 {
        return Err(if status != 0 { status as u32 } else { NTE_FAIL });
    }
    let guard = NCryptHandleGuard(h_key);
    if allow_export {
        set_export_policy_and_finalize(guard.0)?;
    } else {
        let fin_status = unsafe { NCryptFinalizeKey(guard.0, 0) };
        if fin_status != 0 {
            return Err(fin_status as u32);
        }
    }
    Ok(guard)
}

fn leaf_spki_curve_and_pubkey(
    cert_ptr: *const c_void,
) -> Result<(Option<EcCurveKind>, Vec<u8>), u32> {
    if cert_ptr.is_null() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let cert = unsafe { &*(cert_ptr as *const CERT_CONTEXT) };
    if cert.pCertInfo.is_null() {
        return Err(CRYPT_E_BAD_ENCODE);
    }
    let info = unsafe { &*cert.pCertInfo };
    let spki = &info.SubjectPublicKeyInfo;

    let mut curve = None;
    if spki.Algorithm.Parameters.cbData > 0 && !spki.Algorithm.Parameters.pbData.is_null() {
        let param_bytes = unsafe {
            core::slice::from_raw_parts(
                spki.Algorithm.Parameters.pbData,
                spki.Algorithm.Parameters.cbData as usize,
            )
        };
        let mut r = DerSlice::new(param_bytes);
        if let Ok(oid) = r.read_expected(TAG_OBJECT_IDENTIFIER)
            && r.expect_end().is_ok()
        {
            curve = EcCurveKind::from_oid(oid);
        }
    }
    if spki.PublicKey.cUnusedBits != 0
        || spki.PublicKey.cbData == 0
        || spki.PublicKey.pbData.is_null()
    {
        return Err(CRYPT_E_BAD_ENCODE);
    }
    let pub_bytes = unsafe {
        core::slice::from_raw_parts(spki.PublicKey.pbData, spki.PublicKey.cbData as usize)
    };
    Ok((curve, pub_bytes.to_vec()))
}

fn import_ec_sec1_key(
    h_prov: usize,
    sec1_der: &[u8],
    outer_curve: Option<EcCurveKind>,
    cert_ptr: *const c_void,
    param_desc: Option<&NCryptBufferDesc>,
) -> Result<NCryptHandleGuard, u32> {
    let mut top = DerSlice::new(sec1_der);
    let (priv_octets, opt_oid, opt_pub) = top.read_sequence(|seq| {
        if seq.read_small_u8_int()? != 1 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        let priv_octets = seq.read_expected(TAG_OCTET_STRING)?;
        let opt_oid = if seq.peek_tag() == Some(TAG_CTX_CONSTRUCTED_0) {
            let inner = seq.read_expected(TAG_CTX_CONSTRUCTED_0)?;
            let mut sub = DerSlice::new(inner);
            let oid = sub.read_expected(TAG_OBJECT_IDENTIFIER)?;
            sub.expect_end()?;
            Some(oid)
        } else {
            None
        };
        let opt_pub = if seq.peek_tag() == Some(TAG_CTX_CONSTRUCTED_1) {
            let inner = seq.read_expected(TAG_CTX_CONSTRUCTED_1)?;
            let mut sub = DerSlice::new(inner);
            let bits = sub.read_bit_string_bytes()?;
            sub.expect_end()?;
            Some(bits)
        } else {
            None
        };
        Ok((priv_octets, opt_oid, opt_pub))
    })?;
    top.expect_end()?;

    let (cert_curve, cert_pub) = leaf_spki_curve_and_pubkey(cert_ptr)?;
    let inner_curve = match opt_oid {
        Some(oid) => Some(EcCurveKind::from_oid(oid).ok_or(CRYPT_E_BAD_ENCODE)?),
        None => None,
    };
    if let (Some(o), Some(i)) = (outer_curve, inner_curve)
        && o != i
    {
        return Err(NTE_BAD_KEY);
    }
    let curve = outer_curve
        .or(inner_curve)
        .or(cert_curve)
        .ok_or(CRYPT_E_BAD_ENCODE)?;

    let key_len = curve.key_len();
    let expected_pub_len = 1usize.saturating_add(key_len.saturating_mul(2));
    let pub_point = opt_pub.unwrap_or(cert_pub.as_slice());
    if pub_point.len() != expected_pub_len || pub_point.first() != Some(&0x04) {
        return Err(NTE_BAD_KEY);
    }
    let xy = pub_point.get(1..).ok_or(NTE_BAD_KEY)?;
    if priv_octets.is_empty() || priv_octets.len() > key_len {
        return Err(NTE_BAD_KEY);
    }

    let total_len = size_of::<BCRYPT_ECCKEY_BLOB>()
        .checked_add(key_len.saturating_mul(3))
        .ok_or(CRYPT_E_BAD_ENCODE)?;
    let mut blob = ZeroizeVec(Vec::with_capacity(total_len));
    blob.0
        .extend_from_slice(&curve.private_magic().to_le_bytes());
    blob.0.extend_from_slice(&(key_len as u32).to_le_bytes());
    blob.0.extend_from_slice(xy);
    for _ in 0..key_len.saturating_sub(priv_octets.len()) {
        blob.0.push(0);
    }
    blob.0.extend_from_slice(priv_octets);
    import_ncrypt_key(
        h_prov,
        ECCPRIVATEBLOB_W,
        param_desc,
        &blob.0,
        param_desc.is_none(),
    )
}

fn import_rsa_pkcs1_key(
    h_prov: usize,
    pkcs1_der: &[u8],
    param_desc: Option<&NCryptBufferDesc>,
) -> Result<NCryptHandleGuard, u32> {
    let cb_der = u32::try_from(pkcs1_der.len()).map_err(|_| ERROR_INVALID_PARAMETER)?;
    let mut decoded_ptr: *mut u8 = core::ptr::null_mut();
    let mut decoded_len: u32 = 0;
    let ok = unsafe {
        CryptDecodeObjectEx(
            ENCODING_BOTH,
            PKCS_RSA_PRIVATE_KEY,
            pkcs1_der.as_ptr(),
            cb_der,
            CRYPT_DECODE_ALLOC_FLAG,
            core::ptr::null_mut(),
            (&mut decoded_ptr as *mut *mut u8).cast(),
            &mut decoded_len,
        )
    };
    if ok == 0 || decoded_ptr.is_null() || decoded_len == 0 {
        return Err(last_win32_error());
    }
    let _local_guard = LocalSecretGuard {
        ptr: decoded_ptr,
        len: decoded_len as usize,
    };
    let capi_slice = unsafe { core::slice::from_raw_parts(decoded_ptr, decoded_len as usize) };
    import_ncrypt_key(
        h_prov,
        CAPIPRIVATEBLOB_W,
        param_desc,
        capi_slice,
        param_desc.is_none(),
    )
}

fn import_pkcs8_key(
    h_prov: usize,
    pkcs8_der: &[u8],
    cert_ptr: *const c_void,
    param_desc: Option<&NCryptBufferDesc>,
) -> Result<NCryptHandleGuard, u32> {
    let mut top = DerSlice::new(pkcs8_der);
    let (alg_oid, alg_param_oid, priv_octets) = top.read_sequence(|seq| {
        let ver = seq.read_small_u8_int()?;
        if ver > 1 {
            return Err(CRYPT_E_BAD_ENCODE);
        }
        let (alg_oid, alg_param_oid) = seq.read_sequence(|alg| {
            let oid = alg.read_expected(TAG_OBJECT_IDENTIFIER)?;
            let param_oid = if !alg.is_empty() && alg.peek_tag() == Some(TAG_OBJECT_IDENTIFIER) {
                Some(alg.read_expected(TAG_OBJECT_IDENTIFIER)?)
            } else {
                None
            };
            while !alg.is_empty() {
                let _ = alg.read_tlv()?;
            }
            Ok((oid, param_oid))
        })?;
        let priv_octets = seq.read_expected(TAG_OCTET_STRING)?;
        while !seq.is_empty() {
            let _ = seq.read_tlv()?;
        }
        Ok((alg_oid, alg_param_oid, priv_octets))
    })?;
    top.expect_end()?;

    if alg_oid == OID_EC_PUBLIC_KEY_DER
        && let Some(param_oid) = alg_param_oid
        && let Some(curve) = EcCurveKind::from_oid(param_oid)
    {
        return import_ec_sec1_key(h_prov, priv_octets, Some(curve), cert_ptr, param_desc);
    }
    if alg_oid == OID_RSA_ENCRYPTION_DER {
        return import_rsa_pkcs1_key(h_prov, priv_octets, param_desc);
    }
    import_ncrypt_key(
        h_prov,
        PKCS8_PRIVATEKEY_W,
        param_desc,
        pkcs8_der,
        param_desc.is_none(),
    )
}

fn verify_key_matches_cert(h_key: usize, cert_ptr: *const c_void) -> Result<(), u32> {
    let cert = unsafe { &*(cert_ptr as *const CERT_CONTEXT) };
    if cert.pCertInfo.is_null() {
        return Err(CRYPT_E_BAD_ENCODE);
    }
    let info = unsafe { &*cert.pCertInfo };
    let spki = &info.SubjectPublicKeyInfo;

    let mut h_pub: *mut c_void = core::ptr::null_mut();
    let ok_pub = unsafe {
        CryptImportPublicKeyInfoEx2(
            X509_ASN_ENCODING,
            spki as *const CERT_PUBLIC_KEY_INFO,
            0,
            core::ptr::null_mut(),
            &mut h_pub,
        )
    };
    if ok_pub == 0 || h_pub.is_null() {
        return Err(NTE_BAD_KEY);
    }
    let _pub_guard = BCryptKeyGuard(h_pub);

    let is_rsa = !spki.Algorithm.pszObjId.is_null()
        && unsafe { CStr::from_ptr(spki.Algorithm.pszObjId) }.to_str()
            == Ok(OID_RSA_ENCRYPTION_STR);
    let mut rsa_pad = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: SHA256_W.as_ptr(),
    };
    let (pad_ptr, flags) = if is_rsa {
        (
            &mut rsa_pad as *mut BCRYPT_PKCS1_PADDING_INFO as *const c_void,
            BCRYPT_PAD_PKCS1,
        )
    } else {
        (core::ptr::null(), 0)
    };

    let digest = [0x5Au8; 32];
    let mut sig_len: u32 = 0;
    let st_size = unsafe {
        NCryptSignHash(
            h_key,
            pad_ptr,
            digest.as_ptr(),
            digest.len() as u32,
            core::ptr::null_mut(),
            0,
            &mut sig_len,
            flags,
        )
    };
    if st_size != 0 || sig_len == 0 {
        return Err(NTE_BAD_KEY);
    }
    let mut sig = alloc::vec![0u8; sig_len as usize];
    let mut actual_len: u32 = 0;
    let st_sign = unsafe {
        NCryptSignHash(
            h_key,
            pad_ptr,
            digest.as_ptr(),
            digest.len() as u32,
            sig.as_mut_ptr(),
            sig_len,
            &mut actual_len,
            flags,
        )
    };
    if st_sign != 0 || actual_len == 0 {
        return Err(NTE_BAD_KEY);
    }
    let st_ver = unsafe {
        BCryptVerifySignature(
            h_pub,
            pad_ptr,
            digest.as_ptr(),
            digest.len() as u32,
            sig.as_ptr(),
            actual_len,
            flags,
        )
    };
    if st_ver != 0 {
        return Err(NTE_BAD_KEY);
    }
    Ok(())
}

pub(super) fn import_private_key_der(
    prov: usize,
    key_label: &str,
    key_der: &[u8],
    leaf_ptr: *const c_void,
) -> Result<NCryptHandleGuard, u32> {
    let key_guard = match key_label {
        "PRIVATE KEY" => import_pkcs8_key(prov, key_der, leaf_ptr, None)?,
        "EC PRIVATE KEY" => import_ec_sec1_key(prov, key_der, None, leaf_ptr, None)?,
        "RSA PRIVATE KEY" => import_rsa_pkcs1_key(prov, key_der, None)?,
        _ => return Err(CRYPT_E_BAD_ENCODE),
    };
    verify_key_matches_cert(key_guard.0, leaf_ptr)?;
    Ok(key_guard)
}

pub(super) fn attach_ncrypt_key(
    cert_ptr: *const c_void,
    key_guard: NCryptHandleGuard,
) -> Result<(), u32> {
    let ctx = CERT_KEY_CONTEXT {
        cbSize: size_of::<CERT_KEY_CONTEXT>() as u32,
        hCryptProvOrNCryptKey: key_guard.0,
        dwKeySpec: CERT_NCRYPT_KEY_SPEC,
    };
    let ok = unsafe {
        CertSetCertificateContextProperty(
            cert_ptr,
            CERT_KEY_CONTEXT_PROP_ID,
            0,
            (&ctx as *const CERT_KEY_CONTEXT).cast(),
        )
    };
    if ok == 0 {
        return Err(last_win32_error());
    }
    let _ = key_guard.into_raw();
    Ok(())
}

fn export_plain_pkcs8_handle(h_key: usize) -> Result<ZeroizeVec, u32> {
    let mut plain_len: u32 = 0;
    let st1 = unsafe {
        NCryptExportKey(
            h_key,
            0,
            PKCS8_PRIVATEKEY_W.as_ptr(),
            core::ptr::null(),
            core::ptr::null_mut(),
            0,
            &mut plain_len,
            0,
        )
    };
    if st1 != 0 || plain_len == 0 {
        return Err(if st1 != 0 { st1 as u32 } else { NTE_FAIL });
    }
    let mut der = ZeroizeVec(alloc::vec![0u8; plain_len as usize]);
    let mut actual: u32 = 0;
    let st2 = unsafe {
        NCryptExportKey(
            h_key,
            0,
            PKCS8_PRIVATEKEY_W.as_ptr(),
            core::ptr::null(),
            der.0.as_mut_ptr(),
            plain_len,
            &mut actual,
            0,
        )
    };
    if st2 != 0 || actual == 0 {
        return Err(if st2 != 0 { st2 as u32 } else { NTE_FAIL });
    }
    der.0.truncate(actual as usize);
    Ok(der)
}

fn export_pkcs8_via_temp_encrypted(h_key: usize) -> Result<ZeroizeVec, u32> {
    let mut rand_bytes = ZeroizeVec(alloc::vec![0u8; 24]);
    if !crate::fill_random_bytes(&mut rand_bytes.0) {
        return Err(NTE_FAIL);
    }
    let mut wide_secret = ZeroizeU16Vec(Vec::with_capacity(33));
    if let Some(pw_bytes) = rand_bytes.0.get(..16) {
        for &b in pw_bytes {
            let hi = b >> 4;
            let lo = b & 0x0F;
            wide_secret.0.push(u16::from(if hi < 10 {
                b'0' + hi
            } else {
                b'a' + (hi - 10)
            }));
            wide_secret.0.push(u16::from(if lo < 10 {
                b'0' + lo
            } else {
                b'a' + (lo - 10)
            }));
        }
    }
    wide_secret.0.push(0);

    let mut pbe = Pkcs12PbeParamsWithSalt {
        i_iterations: 1,
        cb_salt: 8,
        salt: [0u8; 8],
    };
    if let Some(salt_src) = rand_bytes.0.get(16..24) {
        pbe.salt.copy_from_slice(salt_src);
    }

    let secret_cb = u32::try_from(wide_secret.0.len().saturating_mul(2))
        .map_err(|_| ERROR_INVALID_PARAMETER)?;
    let mut exp_bufs = [
        NCryptBuffer {
            cbBuffer: OID_PBE_SHA1_3DES_CSTR.len() as u32,
            BufferType: NCRYPTBUFFER_PKCS_ALG_OID,
            pvBuffer: OID_PBE_SHA1_3DES_CSTR.as_ptr() as *mut c_void,
        },
        NCryptBuffer {
            cbBuffer: size_of::<Pkcs12PbeParamsWithSalt>() as u32,
            BufferType: NCRYPTBUFFER_PKCS_ALG_PARAM,
            pvBuffer: (&mut pbe as *mut Pkcs12PbeParamsWithSalt).cast(),
        },
        NCryptBuffer {
            cbBuffer: secret_cb,
            BufferType: NCRYPTBUFFER_PKCS_SECRET,
            pvBuffer: wide_secret.0.as_ptr() as *mut c_void,
        },
    ];
    let exp_desc = NCryptBufferDesc {
        ulVersion: NCRYPTBUFFER_VERSION,
        cBuffers: exp_bufs.len() as u32,
        pBuffers: exp_bufs.as_mut_ptr(),
    };

    let mut enc_len: u32 = 0;
    let st1 = unsafe {
        NCryptExportKey(
            h_key,
            0,
            PKCS8_PRIVATEKEY_W.as_ptr(),
            &exp_desc,
            core::ptr::null_mut(),
            0,
            &mut enc_len,
            0,
        )
    };
    if st1 != 0 || enc_len == 0 {
        return Err(if st1 != 0 { st1 as u32 } else { NTE_FAIL });
    }
    let mut enc_der = ZeroizeVec(alloc::vec![0u8; enc_len as usize]);
    let mut actual_enc: u32 = 0;
    let st2 = unsafe {
        NCryptExportKey(
            h_key,
            0,
            PKCS8_PRIVATEKEY_W.as_ptr(),
            &exp_desc,
            enc_der.0.as_mut_ptr(),
            enc_len,
            &mut actual_enc,
            0,
        )
    };
    if st2 != 0 || actual_enc == 0 {
        return Err(if st2 != 0 { st2 as u32 } else { NTE_FAIL });
    }
    enc_der.0.truncate(actual_enc as usize);

    let prov = open_ephemeral_ksp()?;
    let mut imp_bufs = [NCryptBuffer {
        cbBuffer: secret_cb,
        BufferType: NCRYPTBUFFER_PKCS_SECRET,
        pvBuffer: wide_secret.0.as_ptr() as *mut c_void,
    }];
    let imp_desc = NCryptBufferDesc {
        ulVersion: NCRYPTBUFFER_VERSION,
        cBuffers: 1,
        pBuffers: imp_bufs.as_mut_ptr(),
    };
    let temp_key = import_ncrypt_key(
        prov.0,
        PKCS8_PRIVATEKEY_W,
        Some(&imp_desc),
        &enc_der.0,
        true,
    )?;
    export_plain_pkcs8_handle(temp_key.0)
}

pub(super) fn export_pkcs8_der_from_cert(cert_ptr: *const c_void) -> Result<ZeroizeVec, u32> {
    let mut key_ctx = CERT_KEY_CONTEXT {
        cbSize: core::mem::size_of::<CERT_KEY_CONTEXT>() as u32,
        hCryptProvOrNCryptKey: 0,
        dwKeySpec: 0,
    };
    let mut cb_data = core::mem::size_of::<CERT_KEY_CONTEXT>() as u32;
    let prop_ok = unsafe {
        CertGetCertificateContextProperty(
            cert_ptr,
            CERT_KEY_CONTEXT_PROP_ID,
            &mut key_ctx as *mut CERT_KEY_CONTEXT as *mut c_void,
            &mut cb_data,
        )
    };
    let key_guard = if prop_ok != 0
        && key_ctx.dwKeySpec == CERT_NCRYPT_KEY_SPEC
        && key_ctx.hCryptProvOrNCryptKey != 0
    {
        AcquiredKeyGuard {
            handle: key_ctx.hCryptProvOrNCryptKey,
            caller_free: false,
        }
    } else {
        let mut h_key: usize = 0;
        let mut key_spec: u32 = 0;
        let mut caller_free: i32 = 0;
        let ok = unsafe {
            CryptAcquireCertificatePrivateKey(
                cert_ptr,
                CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
                core::ptr::null_mut(),
                &mut h_key,
                &mut key_spec,
                &mut caller_free,
            )
        };
        if ok == 0 || h_key == 0 {
            return Err(last_win32_error());
        }
        AcquiredKeyGuard {
            handle: h_key,
            caller_free: caller_free != 0,
        }
    };
    if let Ok(plain) = export_plain_pkcs8_handle(key_guard.handle) {
        return Ok(plain);
    }
    export_pkcs8_via_temp_encrypted(key_guard.handle)
}

pub(super) fn create_temp_named_schannel_key(
    pkcs8_der: &[u8],
    cert_ptr: *const c_void,
) -> Result<NamedKspContainerGuard, u32> {
    let mut rand = [0u8; 16];
    if !crate::fill_random_bytes(&mut rand) {
        return Err(NTE_FAIL);
    }
    let mut name_w = Vec::with_capacity(49);
    for &ch in b"dotrs-tls-ephem-" {
        name_w.push(u16::from(ch));
    }
    for b in rand {
        let hi = b >> 4;
        let lo = b & 0x0F;
        name_w.push(u16::from(if hi < 10 {
            b'0' + hi
        } else {
            b'a' + (hi - 10)
        }));
        name_w.push(u16::from(if lo < 10 {
            b'0' + lo
        } else {
            b'a' + (lo - 10)
        }));
    }
    name_w.push(0);

    let prov = open_ephemeral_ksp()?;
    let cb_name =
        u32::try_from(name_w.len().saturating_mul(2)).map_err(|_| ERROR_INVALID_PARAMETER)?;
    let mut buf = NCryptBuffer {
        cbBuffer: cb_name,
        BufferType: NCRYPTBUFFER_PKCS_KEY_NAME,
        pvBuffer: name_w.as_ptr() as *mut c_void,
    };
    let desc = NCryptBufferDesc {
        ulVersion: NCRYPTBUFFER_VERSION,
        cBuffers: 1,
        pBuffers: &mut buf,
    };
    let key_guard = import_pkcs8_key(prov.0, pkcs8_der, cert_ptr, Some(&desc))?;
    drop(key_guard);
    Ok(NamedKspContainerGuard(name_w))
}
