use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use dotrs_core::System::IO::{IoError, IoErrorKind, IoResult};
use dotrs_pal::tls::{
    CertificateContext, PalClientAuth, RootCertStore, SP_PROT_TLS1_2_CLIENT, SP_PROT_TLS1_2_SERVER,
    SP_PROT_TLS1_3_CLIENT, SP_PROT_TLS1_3_SERVER,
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

/// TLS サーバーにおけるクライアント証明書要求・検証ポリシー
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClientAuthPolicy {
    /// クライアント証明書を要求しません（既定）。
    #[default]
    None,
    /// クライアント証明書を任意で受け入れます（提示された場合は検証し、未提示でも許可）。
    Optional,
    /// 有効なクライアント証明書の提示を必須とします（mTLS）。
    Required,
}

impl ClientAuthPolicy {
    pub(super) const fn to_pal(self) -> PalClientAuth {
        match self {
            Self::None => PalClientAuth::None,
            Self::Optional => PalClientAuth::Optional,
            Self::Required => PalClientAuth::Required,
        }
    }
}

#[derive(Clone)]
pub(super) struct SharedRootStore(Arc<RootCertStore>);

impl fmt::Debug for SharedRootStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootCertStore")
            .field("count", &self.0.len())
            .finish()
    }
}

impl SharedRootStore {
    pub(super) fn as_inner(&self) -> &RootCertStore {
        &self.0
    }

    fn append_pem(slot: &mut Option<Self>, pem: &str) -> IoResult<()> {
        if let Some(existing) = slot {
            if let Some(mut_store) = Arc::get_mut(&mut existing.0) {
                mut_store.add_pem(pem).map_err(IoError::from_os_error)?;
            } else {
                let mut cloned = existing.0.try_clone().map_err(IoError::from_os_error)?;
                cloned.add_pem(pem).map_err(IoError::from_os_error)?;
                existing.0 = Arc::new(cloned);
            }
            return Ok(());
        }
        let mut store = RootCertStore::new().map_err(IoError::from_os_error)?;
        store.add_pem(pem).map_err(IoError::from_os_error)?;
        *slot = Some(Self(Arc::new(store)));
        Ok(())
    }
}

fn encode_alpn_wire(protocols: &[&str]) -> IoResult<Vec<u8>> {
    let mut total_len = 0usize;
    for &proto in protocols {
        let len = proto.len();
        if len == 0 || len > 255 {
            return Err(IoError::new(
                IoErrorKind::InvalidInput,
                "ALPN プロトコル名は 1〜255 バイトで指定してください",
            ));
        }
        total_len = total_len
            .checked_add(1 + len)
            .filter(|&n| n <= usize::from(u16::MAX))
            .ok_or_else(|| {
                IoError::new(
                    IoErrorKind::InvalidInput,
                    "ALPN プロトコルリストの合計長が上限を超えています",
                )
            })?;
    }
    let mut wire = Vec::with_capacity(total_len);
    for &proto in protocols {
        let len_u8 = u8::try_from(proto.len()).map_err(|_| {
            IoError::new(
                IoErrorKind::InvalidInput,
                "ALPN プロトコル名は 1〜255 バイトで指定してください",
            )
        })?;
        wire.push(len_u8);
        wire.extend_from_slice(proto.as_bytes());
    }
    Ok(wire)
}

/// TLS クライアント接続時の設定（.NET の `SslClientAuthenticationOptions` に相当）
#[derive(Clone, Debug)]
pub struct TlsClientConfig {
    pub(super) verify_certificates: bool,
    pub(super) protocols: SslProtocols,
    pub(super) client_certificate: Option<TlsCertificate>,
    pub(super) custom_roots: Option<SharedRootStore>,
    pub(super) alpn_wire: Vec<u8>,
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
            client_certificate: None,
            custom_roots: None,
            alpn_wire: Vec::new(),
        }
    }

    /// サーバー証明書の検証を有効・無効に設定します（ローカルテストや自己署名証明書向け）。
    pub const fn danger_accept_invalid_certs(mut self, accept: bool) -> Self {
        self.verify_certificates = !accept;
        self
    }

    pub(crate) const fn set_verify_certificates(&mut self, verify: bool) {
        self.verify_certificates = verify;
    }

    /// 使用する TLS プロトコルバージョンを指定します。
    pub const fn with_protocols(mut self, protocols: SslProtocols) -> Self {
        self.protocols = protocols;
        self
    }

    /// mTLS 接続時にサーバーへ提示するクライアント証明書を設定します。
    pub fn with_client_certificate(mut self, cert: TlsCertificate) -> Self {
        self.client_certificate = Some(cert);
        self
    }

    /// システムルート証明書に加えて信頼するカスタムルート CA 証明書（PEM 形式）を追加します。
    pub fn add_root_certificate_pem(mut self, cert_pem: &str) -> IoResult<Self> {
        SharedRootStore::append_pem(&mut self.custom_roots, cert_pem)?;
        Ok(self)
    }

    /// ALPN（Application-Layer Protocol Negotiation）で提示するプロトコル一覧を設定します。
    pub fn with_alpn_protocols(mut self, protocols: &[&str]) -> IoResult<Self> {
        self.alpn_wire = encode_alpn_wire(protocols)?;
        Ok(self)
    }
}

/// TLS サーバー待受時の設定（.NET の `SslServerAuthenticationOptions` に相当）
#[derive(Clone, Debug)]
pub struct TlsServerConfig {
    pub(super) certificate: TlsCertificate,
    pub(super) protocols: SslProtocols,
    pub(super) client_auth: ClientAuthPolicy,
    pub(super) client_cas: Option<SharedRootStore>,
    pub(super) alpn_wire: Vec<u8>,
}

impl TlsServerConfig {
    /// 読み込み済みの `TlsCertificate` からサーバー設定を生成します。
    pub fn from_certificate(certificate: TlsCertificate) -> Self {
        Self {
            certificate,
            protocols: SslProtocols::SystemDefault,
            client_auth: ClientAuthPolicy::None,
            client_cas: None,
            alpn_wire: Vec::new(),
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

    /// クライアント証明書の要求・検証ポリシー（mTLS）を設定します。
    pub const fn with_client_auth(mut self, policy: ClientAuthPolicy) -> Self {
        self.client_auth = policy;
        self
    }

    /// mTLS 時にクライアント証明書を検証する信頼ルート CA 証明書（PEM 形式）を追加します。
    pub fn add_client_ca_pem(mut self, ca_cert_pem: &str) -> IoResult<Self> {
        SharedRootStore::append_pem(&mut self.client_cas, ca_cert_pem)?;
        Ok(self)
    }

    /// サーバーが ALPN 交渉で受け入れるプロトコル一覧（優先順）を設定します。
    pub fn with_alpn_protocols(mut self, protocols: &[&str]) -> IoResult<Self> {
        self.alpn_wire = encode_alpn_wire(protocols)?;
        Ok(self)
    }
}
