pub type SecurityStatus = i32;

pub const SEC_E_OK: SecurityStatus = 0;
pub const SEC_I_CONTINUE_NEEDED: SecurityStatus = 0x0009_0312;
pub const SEC_I_COMPLETE_NEEDED: SecurityStatus = 0x0009_0313;
pub const SEC_I_COMPLETE_AND_CONTINUE: SecurityStatus = 0x0009_0314;
pub const SEC_I_CONTEXT_EXPIRED: SecurityStatus = 0x0009_0317;
pub const SEC_I_RENEGOTIATE: SecurityStatus = 0x0009_0321;

pub const SEC_E_LOGON_DENIED: SecurityStatus = 0x8009_030Cu32 as i32;
pub const SEC_E_NO_CREDENTIALS: SecurityStatus = 0x8009_030Eu32 as i32;
pub const SEC_E_INVALID_TOKEN: SecurityStatus = 0x8009_0308u32 as i32;
pub const SEC_E_MESSAGE_ALTERED: SecurityStatus = 0x8009_030Fu32 as i32;
pub const SEC_E_OUT_OF_SEQUENCE: SecurityStatus = 0x8009_0310u32 as i32;
pub const SEC_E_INCOMPLETE_MESSAGE: SecurityStatus = 0x8009_0318u32 as i32;
pub const SEC_E_ISSUING_CA_UNTRUSTED: SecurityStatus = 0x8009_0319u32 as i32;
pub const SEC_E_WRONG_PRINCIPAL: SecurityStatus = 0x8009_0322u32 as i32;
pub const SEC_E_UNTRUSTED_ROOT: SecurityStatus = 0x8009_0325u32 as i32;
pub const SEC_E_ILLEGAL_MESSAGE: SecurityStatus = 0x8009_0326u32 as i32;
pub const SEC_E_CERT_UNKNOWN: SecurityStatus = 0x8009_0327u32 as i32;
pub const SEC_E_CERT_EXPIRED: SecurityStatus = 0x8009_0328u32 as i32;
pub const SEC_E_ALGORITHM_MISMATCH: SecurityStatus = 0x8009_0331u32 as i32;
pub const SEC_E_APPLICATION_PROTOCOL_MISMATCH: SecurityStatus = 0x8009_0367u32 as i32;

pub const SP_PROT_TLS1_2_SERVER: u32 = 0x0000_0400;
pub const SP_PROT_TLS1_2_CLIENT: u32 = 0x0000_0800;
pub const SP_PROT_TLS1_3_SERVER: u32 = 0x0000_1000;
pub const SP_PROT_TLS1_3_CLIENT: u32 = 0x0000_2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsRole {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PalClientAuth {
    #[default]
    None,
    Optional,
    Required,
}

pub struct TlsClientSessionConfig<'a> {
    pub verify_certs: bool,
    pub enabled_protocols: u32,
    pub client_cert: Option<&'a CertificateContext>,
    pub custom_roots: Option<&'a RootCertStore>,
    pub alpn_wire: &'a [u8],
}

pub struct TlsServerSessionConfig<'a> {
    pub cert: &'a CertificateContext,
    pub enabled_protocols: u32,
    pub client_auth: PalClientAuth,
    pub client_cas: Option<&'a RootCertStore>,
    pub alpn_wire: &'a [u8],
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
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
pub use windows::{CertificateContext, RootCertStore, TlsSession};

#[cfg(target_os = "linux")]
pub use linux::{CertificateContext, RootCertStore, TlsSession};

#[cfg(target_os = "uefi")]
pub use crate::sys::uefi::stubs::tls::{CertificateContext, RootCertStore, TlsSession};

#[cfg(target_os = "none")]
pub use crate::sys::none::stubs::tls::{CertificateContext, RootCertStore, TlsSession};

pub type SchannelSession = TlsSession;
