use super::{
    ASC_FLAGS, ASC_REQ_MUTUAL_AUTH, AcceptSecurityContext, AcquireCredentialsHandleW,
    CompleteAuthToken, DecryptMessage, FreeContextBuffer, ISC_FLAGS, InitializeSecurityContextW,
    PROTO_NEGO_EXT_ALPN, SECBUFFER_DATA, SECBUFFER_EMPTY, SECBUFFER_EXTRA, SECBUFFER_TOKEN,
    SECBUFFER_VERSION, SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
    SecHandle, UNISP_NAME_W,
};
use crate::tls::{
    DecryptStep, HandshakeStep, PalClientAuth, SEC_E_INCOMPLETE_MESSAGE, SEC_E_INVALID_TOKEN,
    SEC_E_OK, SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTEXT_EXPIRED,
    SEC_I_CONTINUE_NEEDED, SEC_I_RENEGOTIATE, SecurityStatus, TlsRole,
};
use alloc::vec::Vec;
use core::ffi::c_void;

const SCH_CREDENTIALS_VERSION: u32 = 5;
// PCT1 | SSL2 | SSL3 | TLS1_0 | TLS1_1 | TLS1_2 | TLS1_3 の全ストリームプロトコルビット
const ALL_CLIENT_PROTOCOLS: u32 = 0x0000_2AAA;
const ALL_SERVER_PROTOCOLS: u32 = 0x0000_1555;
const MAX_TLS_RECORD_PAYLOAD: usize = 16_384 + 2_048;

#[repr(C)]
#[allow(non_snake_case)]
struct TlsParameters {
    cAlpnIds: u32,
    rgstrAlpnIds: *mut c_void,
    grbitDisabledProtocols: u32,
    cDisabledCrypto: u32,
    pDisabledCrypto: *mut c_void,
    dwFlags: u32,
}

#[repr(C)]
#[allow(non_snake_case)]
struct SchCredentials {
    dwVersion: u32,
    dwCredFormat: u32,
    cCreds: u32,
    paCred: *const *const c_void,
    hRootStore: *mut c_void,
    cMappers: u32,
    aphMappers: *mut *mut c_void,
    dwSessionLifespan: u32,
    dwFlags: u32,
    cTlsParameters: u32,
    pTlsParameters: *mut TlsParameters,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordCheck {
    Incomplete,
    Complete(usize),
    Invalid,
}

pub(super) const fn empty_sec_buffer() -> SecBuffer {
    SecBuffer {
        cbBuffer: 0,
        BufferType: SECBUFFER_EMPTY,
        pvBuffer: core::ptr::null_mut(),
    }
}

pub(super) fn inspect_next_record(data: &[u8]) -> RecordCheck {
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

pub(super) fn build_alpn_sec_buffer(alpn_wire: &[u8]) -> Result<Vec<u8>, SecurityStatus> {
    if alpn_wire.is_empty() {
        return Ok(Vec::new());
    }
    let list_size = u16::try_from(alpn_wire.len()).map_err(|_| SEC_E_INVALID_TOKEN)?;
    let ext_size = 4u32.saturating_add(2).saturating_add(u32::from(list_size));
    let mut buf = Vec::with_capacity(10usize.saturating_add(alpn_wire.len()));
    buf.extend_from_slice(&ext_size.to_le_bytes());
    buf.extend_from_slice(&PROTO_NEGO_EXT_ALPN.to_le_bytes());
    buf.extend_from_slice(&list_size.to_le_bytes());
    buf.extend_from_slice(alpn_wire);
    Ok(buf)
}

pub(super) fn acquire_schannel_credentials(
    cred_use: u32,
    cert_ptr: Option<*const c_void>,
    enabled_protocols: u32,
    flags: u32,
) -> Result<SecHandle, SecurityStatus> {
    let raw_cert = cert_ptr.unwrap_or(core::ptr::null());
    let mut tls_params = if enabled_protocols == 0 {
        None
    } else {
        let all_mask = if cred_use == SECPKG_CRED_OUTBOUND {
            ALL_CLIENT_PROTOCOLS
        } else {
            ALL_SERVER_PROTOCOLS
        };
        Some(TlsParameters {
            cAlpnIds: 0,
            rgstrAlpnIds: core::ptr::null_mut(),
            grbitDisabledProtocols: all_mask & !enabled_protocols,
            cDisabledCrypto: 0,
            pDisabledCrypto: core::ptr::null_mut(),
            dwFlags: 0,
        })
    };
    let (c_tls_params, p_tls_params) = match tls_params.as_mut() {
        Some(params) => (1u32, params as *mut TlsParameters),
        None => (0u32, core::ptr::null_mut()),
    };

    let mut cred_data = SchCredentials {
        dwVersion: SCH_CREDENTIALS_VERSION,
        dwCredFormat: 0,
        cCreds: u32::from(cert_ptr.is_some()),
        paCred: if cert_ptr.is_some() {
            &raw_cert as *const *const c_void
        } else {
            core::ptr::null()
        },
        hRootStore: core::ptr::null_mut(),
        cMappers: 0,
        aphMappers: core::ptr::null_mut(),
        dwSessionLifespan: 0,
        dwFlags: flags,
        cTlsParameters: c_tls_params,
        pTlsParameters: p_tls_params,
    };
    let mut cred = SecHandle::invalid();
    let mut expiry: i64 = 0;
    let status = unsafe {
        AcquireCredentialsHandleW(
            core::ptr::null(),
            UNISP_NAME_W.as_ptr(),
            cred_use,
            core::ptr::null_mut(),
            &mut cred_data as *mut SchCredentials as *mut c_void,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut cred,
            &mut expiry,
        )
    };
    if status != SEC_E_OK {
        return Err(status);
    }
    Ok(cred)
}

pub(super) fn drain_out_sec_buffer(out_buffers: &[SecBuffer], out_token: &mut Vec<u8>) {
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
        unsafe { FreeContextBuffer(out_buf.pvBuffer) };
    }
}

pub(super) fn free_out_sec_buffer(out_buffers: &[SecBuffer]) {
    if let Some(out_buf) = out_buffers.first()
        && !out_buf.pvBuffer.is_null()
    {
        unsafe { FreeContextBuffer(out_buf.pvBuffer) };
    }
}

pub(super) fn run_renegotiate_loop(
    cred: &SecHandle,
    context: &mut SecHandle,
    role: TlsRole,
    target_ptr: *const u16,
    client_auth: PalClientAuth,
    renegotiate_token: &mut Vec<u8>,
    out_token: &mut Vec<u8>,
) -> Result<HandshakeStep, SecurityStatus> {
    let asc_flags = if client_auth != PalClientAuth::None {
        ASC_FLAGS | ASC_REQ_MUTUAL_AUTH
    } else {
        ASC_FLAGS
    };
    let mut token = core::mem::take(renegotiate_token);
    loop {
        let mut in_buffers = [empty_sec_buffer(), empty_sec_buffer()];
        let in_count: usize = if !token.is_empty() {
            if let Some(b0) = in_buffers.get_mut(0) {
                b0.cbBuffer = token.len().min(u32::MAX as usize) as u32;
                b0.BufferType = SECBUFFER_TOKEN;
                b0.pvBuffer = token.as_ptr() as *mut c_void;
            }
            2
        } else {
            0
        };
        let mut in_desc = SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: in_count as u32,
            pBuffers: in_buffers.as_mut_ptr(),
        };
        let in_desc_ptr = if in_count == 0 {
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

        let mut attrs: u32 = 0;
        let mut expiry: i64 = 0;
        let status = match role {
            TlsRole::Client => unsafe {
                InitializeSecurityContextW(
                    cred,
                    context,
                    target_ptr,
                    ISC_FLAGS,
                    0,
                    SECURITY_NATIVE_DREP,
                    in_desc_ptr,
                    0,
                    context,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            },
            TlsRole::Server => unsafe {
                AcceptSecurityContext(
                    cred,
                    context,
                    in_desc_ptr,
                    asc_flags,
                    SECURITY_NATIVE_DREP,
                    context,
                    &mut out_desc,
                    &mut attrs,
                    &mut expiry,
                )
            },
        };

        if status == SEC_E_INCOMPLETE_MESSAGE {
            free_out_sec_buffer(&out_buffers);
            *renegotiate_token = token;
            return Ok(HandshakeStep::NeedMoreData);
        }

        if status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE {
            let comp = unsafe { CompleteAuthToken(context, &mut out_desc) };
            if comp != SEC_E_OK {
                free_out_sec_buffer(&out_buffers);
                return Err(comp);
            }
        }

        drain_out_sec_buffer(&out_buffers, out_token);

        if !token.is_empty() {
            let extra_len = in_buffers
                .get(..in_count)
                .and_then(|slice| slice.iter().find(|b| b.BufferType == SECBUFFER_EXTRA))
                .map_or(0, |b| b.cbBuffer as usize);
            if extra_len > 0 && extra_len < token.len() {
                let consumed = token.len().saturating_sub(extra_len);
                token.drain(..consumed);
                if status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED {
                    continue;
                }
                *renegotiate_token = token;
            } else {
                token.clear();
            }
        }

        return match status {
            SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE => {
                Ok(HandshakeStep::Continue { consumed: 0 })
            }
            SEC_E_OK | SEC_I_COMPLETE_NEEDED => Ok(HandshakeStep::Complete { consumed: 0 }),
            err => Err(err),
        };
    }
}

pub(super) fn decrypt_single_record(
    context: &SecHandle,
    in_data: &[u8],
    out_plaintext: &mut Vec<u8>,
    renegotiate_token: &mut Vec<u8>,
) -> Result<DecryptStep, SecurityStatus> {
    if in_data.is_empty() {
        return Ok(DecryptStep::NeedMoreData);
    }
    let feed_len = match inspect_next_record(in_data) {
        RecordCheck::Incomplete => return Ok(DecryptStep::NeedMoreData),
        RecordCheck::Complete(len) => len,
        RecordCheck::Invalid => in_data.len(),
    };
    let Some(record) = in_data.get(..feed_len) else {
        return Ok(DecryptStep::NeedMoreData);
    };

    // DecryptMessage はインプレースで復号するため作業用コピーへ展開する
    let mut work = record.to_vec();
    let mut buffers = [
        SecBuffer {
            cbBuffer: work.len().min(u32::MAX as usize) as u32,
            BufferType: SECBUFFER_DATA,
            pvBuffer: work.as_mut_ptr() as *mut c_void,
        },
        empty_sec_buffer(),
        empty_sec_buffer(),
        empty_sec_buffer(),
    ];
    let mut desc = SecBufferDesc {
        ulVersion: SECBUFFER_VERSION,
        cBuffers: 4,
        pBuffers: buffers.as_mut_ptr(),
    };

    let status = unsafe { DecryptMessage(context, &mut desc, 0, core::ptr::null_mut()) };
    if status == SEC_E_INCOMPLETE_MESSAGE {
        return Ok(DecryptStep::NeedMoreData);
    }

    if status == SEC_E_OK {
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
    }

    let mut extra_buf_opt: Option<&SecBuffer> = None;
    for buf in &buffers {
        if buf.BufferType == SECBUFFER_EXTRA {
            extra_buf_opt = Some(buf);
        }
    }
    let extra_len = extra_buf_opt.map_or(0, |b| b.cbBuffer as usize);

    match status {
        SEC_E_OK => {
            let consumed = work.len().saturating_sub(extra_len);
            Ok(DecryptStep::Data { consumed })
        }
        SEC_I_RENEGOTIATE => {
            if let Some(extra) = extra_buf_opt
                && extra.cbBuffer > 0
            {
                let extra_bytes_len = extra.cbBuffer as usize;
                if !extra.pvBuffer.is_null() {
                    let slice = unsafe {
                        core::slice::from_raw_parts(
                            extra.pvBuffer as *const u8,
                            extra_bytes_len,
                        )
                    };
                    renegotiate_token.extend_from_slice(slice);
                } else if let Some(tail) = work
                    .len()
                    .checked_sub(extra_bytes_len)
                    .and_then(|start| work.get(start..))
                {
                    renegotiate_token.extend_from_slice(tail);
                }
            }
            Ok(DecryptStep::Renegotiate {
                consumed: work.len(),
            })
        }
        SEC_I_CONTEXT_EXPIRED => Ok(DecryptStep::Closed),
        err => Err(err),
    }
}
