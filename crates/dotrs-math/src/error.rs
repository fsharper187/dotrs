use core::fmt;

/// 中間値（0.5 など）の丸め規則（.NET の `System.MidpointRounding` に相当）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MidpointRounding {
    /// 最近接偶数丸め（銀行丸め、.NET 既定）
    #[default]
    ToEven,
    /// 絶対値が大きい側へ丸め（四捨五入）
    AwayFromZero,
    /// 0 方向へ切り捨て（`trunc`）
    ToZero,
    /// 負の無限大方向へ切り下げ（`floor`）
    ToNegativeInfinity,
    /// 正の無限大方向へ切り上げ（`ceil`）
    ToPositiveInfinity,
}

/// 数学演算・数値解析で発生し得るエラーの種別を表します。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MathErrorKind {
    /// 関数の定義域外の引数が渡されました。
    DomainError,
    /// ゼロ除算が発生しました。
    DivideByZero,
    /// 演算結果が表現範囲を超過（オーバーフロー）しました。
    Overflow,
    /// 引数の範囲指定または幾何パラメータが不正です。
    InvalidRange,
    /// 特異行列のため逆行列または分解が存在しません。
    SingularMatrix,
    /// 数値文字列またはバイト列の形式が不正です。
    FormatError,
}

/// 数学演算・数値解析における失敗情報を表すエラー型です。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MathError {
    kind: MathErrorKind,
    message: &'static str,
}

impl MathError {
    /// 指定された種別と静的メッセージから `MathError` を生成します。
    pub const fn new(kind: MathErrorKind, message: &'static str) -> Self {
        Self { kind, message }
    }

    /// エラー種別を返します。
    pub const fn kind(&self) -> MathErrorKind {
        self.kind
    }

    /// 静的エラーメッセージを返します。
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for MathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "数学演算エラー: {}", self.message)
    }
}

impl core::error::Error for MathError {}
