mod config;

pub use config::{
    ClientAuthPolicy, SslProtocols, TlsCertificate, TlsClientConfig, TlsServerConfig,
};

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use dotrs_core::System::IO::{AsyncRead, AsyncWrite, IoError, IoErrorKind, IoResult, Read, Write};
use dotrs_pal::tls::{
    DecryptStep, HandshakeStep, SEC_E_ALGORITHM_MISMATCH, SEC_E_APPLICATION_PROTOCOL_MISMATCH,
    SEC_E_CERT_EXPIRED, SEC_E_CERT_UNKNOWN, SEC_E_ILLEGAL_MESSAGE, SEC_E_INVALID_TOKEN,
    SEC_E_ISSUING_CA_UNTRUSTED, SEC_E_LOGON_DENIED, SEC_E_MESSAGE_ALTERED, SEC_E_NO_CREDENTIALS,
    SEC_E_OUT_OF_SEQUENCE, SEC_E_UNTRUSTED_ROOT, SEC_E_WRONG_PRINCIPAL, SecurityStatus,
    TlsClientSessionConfig, TlsServerSessionConfig, TlsSession,
};

use crate::System::Net::Sockets::TcpStream;

fn map_security_status(status: SecurityStatus) -> IoError {
    match status {
        SEC_E_UNTRUSTED_ROOT
        | SEC_E_CERT_EXPIRED
        | SEC_E_WRONG_PRINCIPAL
        | SEC_E_CERT_UNKNOWN
        | SEC_E_ISSUING_CA_UNTRUSTED
        | SEC_E_NO_CREDENTIALS
        | SEC_E_LOGON_DENIED => IoError::new(
            IoErrorKind::AuthenticationFailed,
            "TLS 証明書の検証または認証に失敗しました",
        ),
        SEC_E_APPLICATION_PROTOCOL_MISMATCH => IoError::new(
            IoErrorKind::AuthenticationFailed,
            "TLS ALPN アプリケーションプロトコルの交渉に失敗しました",
        ),
        SEC_E_INVALID_TOKEN
        | SEC_E_MESSAGE_ALTERED
        | SEC_E_OUT_OF_SEQUENCE
        | SEC_E_ALGORITHM_MISMATCH
        | SEC_E_ILLEGAL_MESSAGE => IoError::new(
            IoErrorKind::InvalidData,
            "TLS プロトコルデータまたは暗号化メッセージが不正です",
        ),
        code => IoError::from_os_error(code as u32),
    }
}

fn new_client_session(config: &TlsClientConfig) -> IoResult<TlsSession> {
    let pal_cfg = TlsClientSessionConfig {
        verify_certs: config.verify_certificates,
        enabled_protocols: config.protocols.to_client_flags(),
        client_cert: config.client_certificate.as_ref().map(|c| &*c.inner),
        custom_roots: config.custom_roots.as_ref().map(|r| r.as_inner()),
        alpn_wire: &config.alpn_wire,
    };
    TlsSession::new_client_with_config(&pal_cfg).map_err(map_security_status)
}

fn new_server_session(config: &TlsServerConfig) -> IoResult<TlsSession> {
    let pal_cfg = TlsServerSessionConfig {
        cert: &config.certificate.inner,
        enabled_protocols: config.protocols.to_server_flags(),
        client_auth: config.client_auth.to_pal(),
        client_cas: config.client_cas.as_ref().map(|r| r.as_inner()),
        alpn_wire: &config.alpn_wire,
    };
    TlsSession::new_server_with_config(&pal_cfg).map_err(map_security_status)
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

/// OS 標準 TLS で暗号化されたストリーム（.NET の `SslStream` に相当）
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

    /// ネゴシエートされた ALPN プロトコル識別子（例: `b"h2"`, `b"http/1.1"`）を返します。
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.session.negotiated_alpn()
    }

    /// ネゴシエートされた ALPN プロトコル識別子を UTF-8 文字列として返します。
    pub fn negotiated_alpn_str(&self) -> Option<&str> {
        self.negotiated_alpn()
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
    }

    /// ピアから証明書が提示され検証済みかを返します。
    pub fn peer_certificate_present(&self) -> bool {
        self.session.peer_certificate_present()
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
        let mut session = new_client_session(config)?;

        let mut recv_buf = Vec::new();
        let mut out_token = Vec::new();
        let initial_res = session.step_handshake(Some(server_name), &[], &mut out_token);
        if !out_token.is_empty() {
            if initial_res.is_ok() {
                stream.write_all(&out_token)?;
                stream.flush()?;
            } else {
                let _ = stream.write_all(&out_token);
                let _ = stream.flush();
            }
        }
        let initial = initial_res.map_err(map_security_status)?;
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
        let mut session = new_server_session(config)?;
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
            let step_res = if recv_buf.is_empty() {
                Ok(HandshakeStep::NeedMoreData)
            } else {
                session.step_handshake(target_name, recv_buf, &mut out_token)
            };

            if !out_token.is_empty() {
                if step_res.is_ok() {
                    stream.write_all(&out_token)?;
                    stream.flush()?;
                } else {
                    let _ = stream.write_all(&out_token);
                    let _ = stream.flush();
                }
            }
            let step = step_res.map_err(map_security_status)?;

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

    fn drive_renegotiate_sync(
        stream: &mut S,
        session: &mut TlsSession,
        recv_buf: &mut Vec<u8>,
    ) -> IoResult<()> {
        let mut out_token = Vec::new();
        let step_res = session.begin_renegotiate(&mut out_token);
        if !out_token.is_empty() {
            if step_res.is_ok() {
                stream.write_all(&out_token)?;
                stream.flush()?;
            } else {
                let _ = stream.write_all(&out_token);
                let _ = stream.flush();
            }
        }
        match step_res.map_err(map_security_status)? {
            HandshakeStep::Complete { .. } | HandshakeStep::NeedMoreData => Ok(()),
            HandshakeStep::Continue { .. } => {
                Self::drive_handshake_sync(stream, session, None, recv_buf)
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
        let mut session = new_client_session(config)?;

        let mut recv_buf = Vec::new();
        let mut out_token = Vec::new();
        let initial_res = session.step_handshake(Some(server_name), &[], &mut out_token);
        if !out_token.is_empty() {
            if initial_res.is_ok() {
                stream.write_all_async(&out_token).await?;
                stream.flush_async().await?;
            } else {
                let _ = stream.write_all_async(&out_token).await;
                let _ = stream.flush_async().await;
            }
        }
        let initial = initial_res.map_err(map_security_status)?;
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
        let mut session = new_server_session(config)?;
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
            let step_res = if recv_buf.is_empty() {
                Ok(HandshakeStep::NeedMoreData)
            } else {
                session.step_handshake(target_name, recv_buf, &mut out_token)
            };

            if !out_token.is_empty() {
                if step_res.is_ok() {
                    stream.write_all_async(&out_token).await?;
                    stream.flush_async().await?;
                } else {
                    let _ = stream.write_all_async(&out_token).await;
                    let _ = stream.flush_async().await;
                }
            }
            let step = step_res.map_err(map_security_status)?;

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

    async fn drive_renegotiate_async(
        stream: &mut S,
        session: &mut TlsSession,
        recv_buf: &mut Vec<u8>,
    ) -> IoResult<()> {
        let mut out_token = Vec::new();
        let step_res = session.begin_renegotiate(&mut out_token);
        if !out_token.is_empty() {
            if step_res.is_ok() {
                stream.write_all_async(&out_token).await?;
                stream.flush_async().await?;
            } else {
                let _ = stream.write_all_async(&out_token).await;
                let _ = stream.flush_async().await;
            }
        }
        match step_res.map_err(map_security_status)? {
            HandshakeStep::Complete { .. } | HandshakeStep::NeedMoreData => Ok(()),
            HandshakeStep::Continue { .. } => {
                Self::drive_handshake_async(stream, session, None, recv_buf).await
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
                        Self::drive_renegotiate_sync(
                            &mut self.stream,
                            &mut self.session,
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
                        Self::drive_renegotiate_async(
                            &mut self.stream,
                            &mut self.session,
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
