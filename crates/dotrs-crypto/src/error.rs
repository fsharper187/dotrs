use core::fmt;

/// 暗号処理で発生し得るエラーの種別を表します。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoErrorKind {
    /// AEAD などの認証タグ検証に失敗しました。
    AuthenticationFailed,
    /// デジタル署名の検証に失敗しました。
    SignatureVerificationFailed,
    /// 鍵のバイト長が不正です。
    InvalidKeyLength,
    /// ナンス（ノンス）のバイト長が不正です。
    InvalidNonceLength,
    /// 認証タグのバイト長が不正です。
    InvalidTagLength,
    /// 出力バッファ長または要求出力長が不正です。
    InvalidOutputLength,
    /// アルゴリズムへ渡されたパラメータが不正です。
    InvalidParameter,
    /// 秘密鍵の形式または値域が不正です。
    InvalidPrivateKey,
    /// 公開鍵の形式または曲線上の妥当性が不正です。
    InvalidPublicKey,
    /// 署名データの形式または値域が不正です。
    InvalidSignature,
    /// PEM 形式のエンコードまたはデコードが不正です。
    InvalidPem,
    /// ASN.1 DER 形式のデータが不正です。
    InvalidAsn1Der,
    /// 未対応またはサポート外の暗号アルゴリズムです。
    UnsupportedAlgorithm,
    /// OS の暗号論的乱数生成に失敗しました。
    RandomGenerationFailed,
}

/// 暗号処理における失敗情報を表すエラー型です。
///
/// 秘密鍵や平文断片がエラー文字列経由で漏洩するのを防ぐため、
/// 固定の静的メッセージのみを保持します。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoError {
    kind: CryptoErrorKind,
    message: &'static str,
}

/// 暗号処理の結果型エイリアスです。
pub type CryptoResult<T> = Result<T, CryptoError>;

impl CryptoError {
    /// 指定された種別と静的エラーメッセージから `CryptoError` を生成します。
    pub const fn new(kind: CryptoErrorKind, message: &'static str) -> Self {
        Self { kind, message }
    }

    /// エラーの種別を返します。
    pub const fn kind(&self) -> CryptoErrorKind {
        self.kind
    }

    /// エラーの詳細メッセージ（静的文字列）を返します。
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "暗号処理エラー: {}", self.message)
    }
}

impl core::error::Error for CryptoError {}
