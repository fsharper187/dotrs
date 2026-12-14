use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use dotrs_core::System::IO::{IoError, IoResult};
use dotrs_pal::tls::{
    CertificateContext, SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_2_SERVER, SP_PROT_TLS1_3_CLIENT,
    SP_PROT_TLS1_3_SERVER,
};

/// ネゴシエート対象または確立済みの TLS プロトコルバージョン（.NET の `SslProtocols` に相当）
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SslProtocols {
    /// OS 既定の強力な TLS バージョンに自動委任します（推奨）。
    SystemDefault,
    /// TLS 1.2 のみを使用します。
    Tls12,
    /// TLS 1.3 のみを使用します。
    Tls13,
    /// TLS 1.2 および TLS 1.3 の両方を許可します。
    Tls12Or13,
}

impl SslProtocols {
    pub(super) fn to_client_flags(self) -> u32 {
        match self {
            Self::SystemDefault => 0,
            Self::Tls12 => SP_PROT_TLS1_2_CLIENT,
            Self::Tls13 => SP_PROT_TLS1_3_CLIENT,
            Self::Tls12Or13 => SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT,
        }
    }

    pub(super) fn to_server_flags(self) -> u32 {
        match self {
            Self::SystemDefault => 0,
            Self::Tls12 => SP_PROT_TLS1_2_SERVER,
            Self::Tls13 => SP_PROT_TLS1_3_SERVER,
            Self::Tls12Or13 => SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER,
        }
    }

    pub(super) fn from_os_flags(flags: u32) -> Option<Self> {
        if (flags & (SP_PROT_TLS1_3_CLIENT | SP_PROT_TLS1_3_SERVER)) != 0 {
            Some(Self::Tls13)
        } else if (flags & (SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_2_SERVER)) != 0 {
            Some(Self::Tls12)
        } else {
            None
        }
    }
}

/// TLS サーバーまたはクライアントで用いる証明書＋秘密鍵バンドル（.NET の `X509Certificate2` 認証用途に相当）
#[derive(Clone)]
pub struct TlsCertificate {
    pub(super) inner: Arc<CertificateContext>,
}

impl fmt::Debug for TlsCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsCertificate")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

impl TlsCertificate {
    /// 指定した X.500 サブジェクト名（例: `"CN=localhost"`）でエフェメラル自己署名証明書を生成します。
    pub fn create_self_signed(subject_x500: &str) -> IoResult<Self> {
        let cert =
            CertificateContext::create_self_signed(subject_x500).map_err(IoError::from_os_error)?;
        Ok(Self {
            inner: Arc::new(cert),
        })
    }

    /// PEM 形式の証明書チェーンと秘密鍵（PKCS#8 / SEC1 / PKCS#1）から証明書バンドルを読み込みます。
    pub fn from_pem(cert_chain_pem: &str, private_key_pem: &str) -> IoResult<Self> {
        let cert = CertificateContext::from_pem(cert_chain_pem, private_key_pem)
            .map_err(IoError::from_os_error)?;
        Ok(Self {
            inner: Arc::new(cert),
        })
    }

    /// PFX (PKCS#12) バイト列とパスワードから証明書バンドルを読み込みます。
    pub fn from_pfx(pfx_bytes: &[u8], password: &str) -> IoResult<Self> {
        let cert =
            CertificateContext::from_pfx(pfx_bytes, password).map_err(IoError::from_os_error)?;
        Ok(Self {
            inner: Arc::new(cert),
        })
    }

    /// リーフ証明書の公開証明書のみを PEM 文字列としてエクスポートします。
    pub fn to_cert_pem(&self) -> IoResult<String> {
        self.inner.to_cert_pem().map_err(IoError::from_os_error)
    }

    /// リーフ証明書と PKCS#8 秘密鍵を PEM 文字列ペアとしてエクスポートします。
    pub fn export_pem(&self) -> IoResult<(String, String)> {
        self.inner.export_pem().map_err(IoError::from_os_error)
    }

    /// 証明書と秘密鍵を PFX (PKCS#12) バイト列としてエクスポートします。
    pub fn export_pfx(&self, password: &str) -> IoResult<Vec<u8>> {
        self.inner
            .export_pfx(password)
            .map_err(IoError::from_os_error)
    }
}

/// TLS クライアント接続時の設定（.NET の `SslClientAuthenticationOptions` に相当）
#[derive(Clone, Debug)]
pub struct TlsClientConfig {
    pub(super) verify_certificates: bool,
    pub(super) protocols: SslProtocols,
}

impl Default for TlsClientConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl TlsClientConfig {
    /// 標準の安全な設定（システムルート証明書と SNI ホスト名を自動検証）を生成します。
    pub const fn new() -> Self {
        Self {
            verify_certificates: true,
            protocols: SslProtocols::SystemDefault,
        }
    }

    /// サーバー証明書の検証を有効・無効に設定します（ローカルテストや自己署名証明書向け）。
    pub const fn danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.verify_certificates = !accept;
        self
    }

    /// 使用する TLS プロトコルバージョンを指定します。
    pub const fn with_protocols(mut self, protocols: SslProtocols) -> Self {
        self.protocols = protocols;
        self
    }
}

/// TLS サーバー待受時の設定（.NET の `SslServerAuthenticationOptions` に相当）
#[derive(Clone, Debug)]
pub struct TlsServerConfig {
    pub(super) certificate: TlsCertificate,
    pub(super) protocols: SslProtocols,
}

impl TlsServerConfig {
    /// 読み込み済みの `TlsCertificate` からサーバー設定を生成します。
    pub fn from_certificate(certificate: TlsCertificate) -> Self {
        Self {
            certificate,
            protocols: SslProtocols::SystemDefault,
        }
    }

    /// PEM 形式の証明書チェーンと秘密鍵からサーバー設定を生成します。
    pub fn from_pem(cert_chain_pem: &str, private_key_pem: &str) -> IoResult<Self> {
        let certificate = TlsCertificate::from_pem(cert_chain_pem, private_key_pem)?;
        Ok(Self::from_certificate(certificate))
    }

    /// PFX (PKCS#12) バイト列とパスワードからサーバー設定を生成します。
    pub fn from_pfx(pfx_bytes: &[u8], password: &str) -> IoResult<Self> {
        let certificate = TlsCertificate::from_pfx(pfx_bytes, password)?;
        Ok(Self::from_certificate(certificate))
    }

    /// 指定した X.500 サブジェクト名（例: `"CN=localhost"`）で自己署名サーバー設定を生成します。
    pub fn self_signed(subject_x500: &str) -> IoResult<Self> {
        let certificate = TlsCertificate::create_self_signed(subject_x500)?;
        Ok(Self::from_certificate(certificate))
    }

    /// 使用する TLS プロトコルバージョンを指定します。
    pub const fn with_protocols(mut self, protocols: SslProtocols) -> Self {
        self.protocols = protocols;
        self
    }
}
