use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};
use dotrs_pal::tls::{
    CertificateContext, DecryptStep, HandshakeStep, SEC_E_ALGORITHM_MISMATCH, SEC_E_CERT_EXPIRED,
    SEC_E_CERT_UNKNOWN, SEC_E_INVALID_TOKEN, SEC_E_ISSUING_CA_UNTRUSTED, SEC_E_MESSAGE_ALTERED,
    SEC_E_OUT_OF_SEQUENCE, SEC_E_UNTRUSTED_ROOT, SEC_E_WRONG_PRINCIPAL, SP_PROT_TLS1_2_CLIENT,
    SP_PROT_TLS1_2_SERVER, SP_PROT_TLS1_3_CLIENT, SP_PROT_TLS1_3_SERVER, SecurityStatus,
    TlsSession,
};

use crate::System::Net::Sockets::TcpStream;

/// ネゴシエート対象または確立済みの TLS プロトコルバージョン（.NET の SslProtocols に相当）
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
    fn to_client_flags(self) -> u32 {
        match self {
            Self::SystemDefault => 0,
            Self::Tls12 => SP_PROT_TLS1_2_CLIENT,
            Self::Tls13 => SP_PROT_TLS1_3_CLIENT,
            Self::Tls12Or13 => SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_3_CLIENT,
        }
    }

    fn to_server_flags(self) -> u32 {
        match self {
            Self::SystemDefault => 0,
            Self::Tls12 => SP_PROT_TLS1_2_SERVER,
            Self::Tls13 => SP_PROT_TLS1_3_SERVER,
            Self::Tls12Or13 => SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER,
        }
    }

    fn from_os_flags(flags: u32) -> Option<Self> {
        if (flags & (SP_PROT_TLS1_3_CLIENT | SP_PROT_TLS1_3_SERVER)) != 0 {
            Some(Self::Tls13)
        } else if (flags & (SP_PROT_TLS1_2_CLIENT | SP_PROT_TLS1_2_SERVER)) != 0 {
            Some(Self::Tls12)
        } else {
            None
        }
    }
}

/// TLS クライアント接続時の設定（.NET の SslClientAuthenticationOptions に相当）
#[derive(Clone, Debug)]
pub struct TlsClientConfig {
    verify_certificates: bool,
    protocols: SslProtocols,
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

/// TLS サーバー待受時の設定（.NET の SslServerAuthenticationOptions に相当）
pub struct TlsServerConfig {
    certificate: CertificateContext,
    protocols: SslProtocols,
}

impl TlsServerConfig {
    /// 指定した X.500 サブジェクト名（例: `"CN=localhost"`）で自己署名サーバー設定を生成します。
    pub fn self_signed(subject_x500: &str) -> IoResult<Self> {
        let certificate =
            CertificateContext::create_self_signed(subject_x500).map_err(IoError::from_os_error)?;
        Ok(Self {
            certificate,
            protocols: SslProtocols::SystemDefault,
        })
    }

    /// 使用する TLS プロトコルバージョンを指定します。
    pub const fn with_protocols(mut self, protocols: SslProtocols) -> Self {
        self.protocols = protocols;
        self
    }
}

fn map_security_status(status: SecurityStatus) -> IoError {
    match status {
        SEC_E_UNTRUSTED_ROOT
        | SEC_E_CERT_EXPIRED
        | SEC_E_WRONG_PRINCIPAL
        | SEC_E_CERT_UNKNOWN
        | SEC_E_ISSUING_CA_UNTRUSTED => IoError::new(
            IoErrorKind::AuthenticationFailed,
            "TLS サーバー証明書の検証に失敗しました",
        ),
        SEC_E_INVALID_TOKEN
        | SEC_E_MESSAGE_ALTERED
        | SEC_E_OUT_OF_SEQUENCE
        | SEC_E_ALGORITHM_MISMATCH => IoError::new(
            IoErrorKind::InvalidData,
            "TLS プロトコルデータまたは暗号化メッセージが不正です",
        ),
        code => IoError::from_os_error(code as u32),
    }
}

fn consume_prefix(buf: &mut Vec<u8>, consumed: usize) {
    if consumed == 0 {
        return;
    }
    if consumed >= buf.len() {
        buf.clear();
    } else {
        buf.drain(..consumed);
    }
}

/// OS 標準 TLS で暗号化されたストリーム（.NET の SslStream に相当）
pub struct TlsStream<S = TcpStream> {
    stream: S,
    session: TlsSession,
    encrypted_buf: Vec<u8>,
    decrypted_buf: Vec<u8>,
    decrypted_pos: usize,
    read_closed: bool,
    write_closed: bool,
}

impl<S: fmt::Debug> fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsStream")
            .field("stream", &self.stream)
            .field("protocol", &self.negotiated_protocol())
            .field("read_closed", &self.read_closed)
            .field("write_closed", &self.write_closed)
            .finish()
    }
}

impl<S> TlsStream<S> {
    /// 確立された TLS プロトコルバージョンを返します。
    pub fn negotiated_protocol(&self) -> Option<SslProtocols> {
        self.session
            .negotiated_protocol()
            .and_then(SslProtocols::from_os_flags)
    }

    pub const fn get_ref(&self) -> &S {
        &self.stream
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: Read + Write> TlsStream<S> {
    /// 既存のストリーム上で TLS クライアントハンドシェイクを実行します（OS ルート証明書＋SNI 検証有効）。
    pub fn connect(stream: S, server_name: &str) -> IoResult<Self> {
        Self::connect_with_config(stream, server_name, &TlsClientConfig::new())
    }

    /// 設定を指定して TLS クライアントハンドシェイクを実行します（同期）。
    pub fn connect_with_config(
        mut stream: S,
        server_name: &str,
        config: &TlsClientConfig,
    ) -> IoResult<Self> {
        let mut session = TlsSession::new_client(
            config.verify_certificates,
            config.protocols.to_client_flags(),
        )
        .map_err(map_security_status)?;

        let mut recv_buf = Vec::new();
        let mut out_token = Vec::new();
        let initial = session
            .step_handshake(Some(server_name), &[], &mut out_token)
            .map_err(map_security_status)?;
        if !out_token.is_empty() {
            stream.write_all(&out_token)?;
            stream.flush()?;
        }
        if !matches!(initial, HandshakeStep::Complete { .. }) {
            Self::drive_handshake_sync(
                &mut stream,
                &mut session,
                Some(server_name),
                &mut recv_buf,
            )?;
        }

        Ok(Self {
            stream,
            session,
            encrypted_buf: recv_buf,
            decrypted_buf: Vec::new(),
            decrypted_pos: 0,
            read_closed: false,
            write_closed: false,
        })
    }

    /// サーバー側としてクライアントからの TLS ハンドシェイクを受け入れます（同期）。
    pub fn accept(mut stream: S, config: &TlsServerConfig) -> IoResult<Self> {
        let mut session =
            TlsSession::new_server(&config.certificate, config.protocols.to_server_flags())
                .map_err(map_security_status)?;
        let mut recv_buf = Vec::new();
        Self::drive_handshake_sync(&mut stream, &mut session, None, &mut recv_buf)?;

        Ok(Self {
            stream,
            session,
            encrypted_buf: recv_buf,
            decrypted_buf: Vec::new(),
            decrypted_pos: 0,
            read_closed: false,
            write_closed: false,
        })
    }

    fn drive_handshake_sync(
        stream: &mut S,
        session: &mut TlsSession,
        target_name: Option<&str>,
        recv_buf: &mut Vec<u8>,
    ) -> IoResult<()> {
        loop {
            let mut out_token = Vec::new();
            let step = if recv_buf.is_empty() {
                HandshakeStep::NeedMoreData
            } else {
                session
                    .step_handshake(target_name, recv_buf, &mut out_token)
                    .map_err(map_security_status)?
            };

            if !out_token.is_empty() {
                stream.write_all(&out_token)?;
                stream.flush()?;
            }

            match step {
                HandshakeStep::NeedMoreData => {
                    let mut chunk = [0u8; 4096];
                    let n = stream.read(&mut chunk)?;
                    if n == 0 {
                        return Err(IoError::new(
                            IoErrorKind::UnexpectedEof,
                            "TLS ハンドシェイクの途中で接続が切断されました",
                        ));
                    }
                    let Some(received) = chunk.get(..n) else {
                        return Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "TLS 受信サイズがバッファ長を超えました",
                        ));
                    };
                    recv_buf.extend_from_slice(received);
                }
                HandshakeStep::Continue { consumed } => {
                    consume_prefix(recv_buf, consumed);
                }
                HandshakeStep::Complete { consumed } => {
                    consume_prefix(recv_buf, consumed);
                    return Ok(());
                }
            }
        }
    }

    /// TLS `close_notify` アラートを送信して暗号化セッションを正常終了します。
    pub fn shutdown_tls(&mut self) -> IoResult<()> {
        if self.write_closed {
            return Ok(());
        }
        self.write_closed = true;
        let mut out_token = Vec::new();
        self.session
            .build_shutdown_token(&mut out_token)
            .map_err(map_security_status)?;
        if !out_token.is_empty() {
            self.stream.write_all(&out_token)?;
            self.stream.flush()?;
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite> TlsStream<S> {
    /// 非同期で TLS クライアントハンドシェイクを実行します（OS ルート証明書＋SNI 検証有効）。
    pub async fn connect_async(stream: S, server_name: &str) -> IoResult<Self> {
        Self::connect_with_config_async(stream, server_name, &TlsClientConfig::new()).await
    }

    /// 設定を指定して非同期 TLS クライアントハンドシェイクを実行します。
    pub async fn connect_with_config_async(
        mut stream: S,
        server_name: &str,
        config: &TlsClientConfig,
    ) -> IoResult<Self> {
        let mut session = TlsSession::new_client(
            config.verify_certificates,
            config.protocols.to_client_flags(),
        )
        .map_err(map_security_status)?;

        let mut recv_buf = Vec::new();
        let mut out_token = Vec::new();
        let initial = session
            .step_handshake(Some(server_name), &[], &mut out_token)
            .map_err(map_security_status)?;
        if !out_token.is_empty() {
            stream.write_all_async(&out_token).await?;
            stream.flush_async().await?;
        }
        if !matches!(initial, HandshakeStep::Complete { .. }) {
            let owned_name = String::from(server_name);
            Self::drive_handshake_async(
                &mut stream,
                &mut session,
                Some(owned_name.as_str()),
                &mut recv_buf,
            )
            .await?;
        }

        Ok(Self {
            stream,
            session,
            encrypted_buf: recv_buf,
            decrypted_buf: Vec::new(),
            decrypted_pos: 0,
            read_closed: false,
            write_closed: false,
        })
    }

    /// サーバー側としてクライアントからの非同期 TLS ハンドシェイクを受け入れます。
    pub async fn accept_async(mut stream: S, config: &TlsServerConfig) -> IoResult<Self> {
        let mut session =
            TlsSession::new_server(&config.certificate, config.protocols.to_server_flags())
                .map_err(map_security_status)?;
        let mut recv_buf = Vec::new();
        Self::drive_handshake_async(&mut stream, &mut session, None, &mut recv_buf).await?;

        Ok(Self {
            stream,
            session,
            encrypted_buf: recv_buf,
            decrypted_buf: Vec::new(),
            decrypted_pos: 0,
            read_closed: false,
            write_closed: false,
        })
    }

    async fn drive_handshake_async(
        stream: &mut S,
        session: &mut TlsSession,
        target_name: Option<&str>,
        recv_buf: &mut Vec<u8>,
    ) -> IoResult<()> {
        loop {
            let mut out_token = Vec::new();
            let step = if recv_buf.is_empty() {
                HandshakeStep::NeedMoreData
            } else {
                session
                    .step_handshake(target_name, recv_buf, &mut out_token)
                    .map_err(map_security_status)?
            };

            if !out_token.is_empty() {
                stream.write_all_async(&out_token).await?;
                stream.flush_async().await?;
            }

            match step {
                HandshakeStep::NeedMoreData => {
                    let mut chunk = [0u8; 4096];
                    let n = stream.read_async(&mut chunk).await?;
                    if n == 0 {
                        return Err(IoError::new(
                            IoErrorKind::UnexpectedEof,
                            "TLS ハンドシェイクの途中で接続が切断されました",
                        ));
                    }
                    let Some(received) = chunk.get(..n) else {
                        return Err(IoError::new(
                            IoErrorKind::InvalidData,
                            "TLS 受信サイズがバッファ長を超えました",
                        ));
                    };
                    recv_buf.extend_from_slice(received);
                }
                HandshakeStep::Continue { consumed } => {
                    consume_prefix(recv_buf, consumed);
                }
                HandshakeStep::Complete { consumed } => {
                    consume_prefix(recv_buf, consumed);
                    return Ok(());
                }
            }
        }
    }

    /// 非同期で TLS `close_notify` アラートを送信してセッションを正常終了します。
    pub async fn shutdown_tls_async(&mut self) -> IoResult<()> {
        if self.write_closed {
            return Ok(());
        }
        self.write_closed = true;
        let mut out_token = Vec::new();
        self.session
            .build_shutdown_token(&mut out_token)
            .map_err(map_security_status)?;
        if !out_token.is_empty() {
            self.stream.write_all_async(&out_token).await?;
            self.stream.flush_async().await?;
        }
        Ok(())
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            if let Some(available) = self.decrypted_buf.get(self.decrypted_pos..)
                && !available.is_empty()
            {
                let amt = buf.len().min(available.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..amt), available.get(..amt)) {
                    dst.copy_from_slice(src);
                }
                self.decrypted_pos = self.decrypted_pos.saturating_add(amt);
                if self.decrypted_pos >= self.decrypted_buf.len() {
                    self.decrypted_buf.clear();
                    self.decrypted_pos = 0;
                }
                return Ok(amt);
            }

            if self.read_closed {
                return Ok(0);
            }

            if !self.encrypted_buf.is_empty() {
                match self
                    .session
                    .decrypt(&self.encrypted_buf, &mut self.decrypted_buf)
                    .map_err(map_security_status)?
                {
                    DecryptStep::Data { consumed } => {
                        consume_prefix(&mut self.encrypted_buf, consumed);
                        continue;
                    }
                    DecryptStep::Renegotiate { consumed } => {
                        consume_prefix(&mut self.encrypted_buf, consumed);
                        Self::drive_handshake_sync(
                            &mut self.stream,
                            &mut self.session,
                            None,
                            &mut self.encrypted_buf,
                        )?;
                        continue;
                    }
                    DecryptStep::Closed => {
                        self.encrypted_buf.clear();
                        self.read_closed = true;
                        continue;
                    }
                    DecryptStep::NeedMoreData => {}
                }
            }

            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk)?;
            if n == 0 {
                if self.encrypted_buf.is_empty() {
                    self.read_closed = true;
                    return Ok(0);
                }
                return Err(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "不完全な TLS レコードの途中で接続が切断されました",
                ));
            }
            let Some(received) = chunk.get(..n) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "TLS 受信サイズがバッファ長を超えました",
                ));
            };
            self.encrypted_buf.extend_from_slice(received);
        }
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.write_closed {
            return Err(IoError::new(
                IoErrorKind::NotConnected,
                "すでに終了済みの TLS セッションには書き込めません",
            ));
        }

        let mut record = Vec::new();
        let consumed = self
            .session
            .encrypt(buf, &mut record)
            .map_err(map_security_status)?;
        self.stream.write_all(&record)?;
        Ok(consumed)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.stream.flush()
    }
}

impl<S: AsyncRead + AsyncWrite> AsyncRead for TlsStream<S> {
    async fn read_async(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            if let Some(available) = self.decrypted_buf.get(self.decrypted_pos..)
                && !available.is_empty()
            {
                let amt = buf.len().min(available.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..amt), available.get(..amt)) {
                    dst.copy_from_slice(src);
                }
                self.decrypted_pos = self.decrypted_pos.saturating_add(amt);
                if self.decrypted_pos >= self.decrypted_buf.len() {
                    self.decrypted_buf.clear();
                    self.decrypted_pos = 0;
                }
                return Ok(amt);
            }

            if self.read_closed {
                return Ok(0);
            }

            if !self.encrypted_buf.is_empty() {
                match self
                    .session
                    .decrypt(&self.encrypted_buf, &mut self.decrypted_buf)
                    .map_err(map_security_status)?
                {
                    DecryptStep::Data { consumed } => {
                        consume_prefix(&mut self.encrypted_buf, consumed);
                        continue;
                    }
                    DecryptStep::Renegotiate { consumed } => {
                        consume_prefix(&mut self.encrypted_buf, consumed);
                        Self::drive_handshake_async(
                            &mut self.stream,
                            &mut self.session,
                            None,
                            &mut self.encrypted_buf,
                        )
                        .await?;
                        continue;
                    }
                    DecryptStep::Closed => {
                        self.encrypted_buf.clear();
                        self.read_closed = true;
                        continue;
                    }
                    DecryptStep::NeedMoreData => {}
                }
            }

            let mut chunk = [0u8; 4096];
            let n = self.stream.read_async(&mut chunk).await?;
            if n == 0 {
                if self.encrypted_buf.is_empty() {
                    self.read_closed = true;
                    return Ok(0);
                }
                return Err(IoError::new(
                    IoErrorKind::UnexpectedEof,
                    "不完全な TLS レコードの途中で接続が切断されました",
                ));
            }
            let Some(received) = chunk.get(..n) else {
                return Err(IoError::new(
                    IoErrorKind::InvalidData,
                    "TLS 受信サイズがバッファ長を超えました",
                ));
            };
            self.encrypted_buf.extend_from_slice(received);
        }
    }
}

impl<S: AsyncRead + AsyncWrite> AsyncWrite for TlsStream<S> {
    async fn write_async(&mut self, buf: &[u8]) -> IoResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.write_closed {
            return Err(IoError::new(
                IoErrorKind::NotConnected,
                "すでに終了済みの TLS セッションには書き込めません",
            ));
        }

        let mut record = Vec::new();
        let consumed = self
            .session
            .encrypt(buf, &mut record)
            .map_err(map_security_status)?;
        self.stream.write_all_async(&record).await?;
        Ok(consumed)
    }

    async fn flush_async(&mut self) -> IoResult<()> {
        self.stream.flush_async().await
    }
}
