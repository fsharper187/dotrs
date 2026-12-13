use crate::console::{Console, ConsoleColor};
use crate::env::Environment;
use crate::time::UtcDateTime;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicU8, Ordering};
use dotrs_pal::{OnceLock, RwLock};

/// ログメッセージの重要度レベルを表します（値が大きいほど重大）。
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Information = 2,
    Warning = 3,
    Error = 4,
    Critical = 5,
    None = 6,
}

impl LogLevel {
    /// ログレベルの正式名称を返します。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "Trace",
            Self::Debug => "Debug",
            Self::Information => "Information",
            Self::Warning => "Warning",
            Self::Error => "Error",
            Self::Critical => "Critical",
            Self::None => "None",
        }
    }

    /// ログ行プレフィックス用の 3 文字短縮ラベルを返します。
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Trace => "TRC",
            Self::Debug => "DBG",
            Self::Information => "INF",
            Self::Warning => "WRN",
            Self::Error => "ERR",
            Self::Critical => "CRT",
            Self::None => "NON",
        }
    }

    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Trace,
            1 => Self::Debug,
            2 => Self::Information,
            3 => Self::Warning,
            4 => Self::Error,
            5 => Self::Critical,
            _ => Self::None,
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 1 件の構造化ログイベントを表すゼロ確保レコードです。
#[derive(Clone, Copy, Debug)]
pub struct LogRecord<'a> {
    pub level: LogLevel,
    pub target: &'a str,
    pub message: fmt::Arguments<'a>,
    pub timestamp: Option<UtcDateTime>,
    pub key_values: &'a [(&'a str, &'a str)],
}

impl<'a> LogRecord<'a> {
    /// 指定されたレベル・ターゲット・フォーマット済み本文から `LogRecord` を生成します。
    pub const fn new(level: LogLevel, target: &'a str, message: fmt::Arguments<'a>) -> Self {
        Self {
            level,
            target,
            message,
            timestamp: None,
            key_values: &[],
        }
    }

    /// 明示的な UTC タイムスタンプを設定します。
    pub const fn with_timestamp(mut self, ts: UtcDateTime) -> Self {
        self.timestamp = Some(ts);
        self
    }

    /// 構造化キー・バリュー属性スライスを設定します。
    pub const fn with_key_values(mut self, kvs: &'a [(&'a str, &'a str)]) -> Self {
        self.key_values = kvs;
        self
    }
}

/// 別リポジトリ群（`dotrs-kestrel`, `dotrs-webjob`, `dotrs-sqlclient` 等）間の共通ロギング境界トレイトです。
/// `&dyn Logger` / `Arc<dyn Logger>` として共有できるようオブジェクト安全に設計されています。
pub trait Logger: Send + Sync {
    /// 指定されたログレベルが出力対象として有効かを返します。
    fn is_enabled(&self, level: LogLevel) -> bool;

    /// 1 件のログレコードを出力します。
    fn log(&self, record: &LogRecord<'_>);
}

/// すべてのログ出力を破棄する無操作ロガーです。
#[derive(Clone, Copy, Debug, Default)]
pub struct NullLogger;

impl Logger for NullLogger {
    fn is_enabled(&self, _level: LogLevel) -> bool {
        false
    }

    fn log(&self, _record: &LogRecord<'_>) {}
}

/// 共有可能な静的 `NullLogger` インスタンスです。
pub static NULL_LOGGER: NullLogger = NullLogger;

/// `ConsoleLogger` の ANSI カラー出力制御ポリシーです。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

/// 標準出力または標準エラー出力へ 1 行単位でアトミックに整形出力するロガー実装です。
#[derive(Clone, Copy, Debug)]
pub struct ConsoleLogger {
    min_level: LogLevel,
    use_stderr: bool,
    color: ColorChoice,
    use_jst: bool,
}

impl Default for ConsoleLogger {
    fn default() -> Self {
        Self::new(LogLevel::Information)
    }
}

impl ConsoleLogger {
    /// 指定された最小ログレベルで新しい `ConsoleLogger` を生成します（既定: stdout・Auto カラー・UTC）。
    pub const fn new(min_level: LogLevel) -> Self {
        Self {
            min_level,
            use_stderr: false,
            color: ColorChoice::Auto,
            use_jst: false,
        }
    }

    /// 出力先を標準エラー出力 (`true`) または標準出力 (`false`) へ切り替えます。
    pub const fn with_stderr(mut self, use_stderr: bool) -> Self {
        self.use_stderr = use_stderr;
        self
    }

    /// ANSI カラー出力モードを設定します。
    pub const fn with_color(mut self, color: ColorChoice) -> Self {
        self.color = color;
        self
    }

    /// タイムスタンプを日本標準時 (`+09:00`) 表記にするかを設定します。
    pub const fn with_jst(mut self, use_jst: bool) -> Self {
        self.use_jst = use_jst;
        self
    }

    fn should_use_color(&self) -> bool {
        match self.color {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto => {
                if Environment::get_var("NO_COLOR").is_some_and(|v| !v.is_empty()) {
                    return false;
                }
                if self.use_stderr {
                    Console::is_stderr_terminal()
                } else {
                    Console::is_stdout_terminal()
                }
            }
        }
    }

    /// 1 件の `LogRecord` を 1 行の文字列（末尾改行なし）へ整形します。
    pub fn format_record(&self, record: &LogRecord<'_>) -> String {
        let mut out = String::with_capacity(96);
        let ts = record.timestamp.unwrap_or_else(UtcDateTime::now);

        if self.use_jst {
            let jst = ts.to_jst();
            let (year, month, day, hour, minute, second) = jst.to_ymd_hms();
            let millis = jst.subsec_millis();
            let _ = write!(
                out,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}+09:00"
            );
        } else {
            let (year, month, day, hour, minute, second) = ts.to_ymd_hms();
            let millis = ts.subsec_millis();
            let _ = write!(
                out,
                "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
            );
        }

        out.push_str(" [");
        if self.should_use_color() {
            let fg = match record.level {
                LogLevel::Trace => ConsoleColor::BrightBlack,
                LogLevel::Debug => ConsoleColor::Cyan,
                LogLevel::Information => ConsoleColor::Green,
                LogLevel::Warning => ConsoleColor::Yellow,
                LogLevel::Error => ConsoleColor::Red,
                LogLevel::Critical => ConsoleColor::BrightRed,
                LogLevel::None => ConsoleColor::Default,
            };
            fg.write_fg_ansi(&mut out);
            out.push_str(record.level.short_label());
            out.push_str("\x1b[0m");
        } else {
            out.push_str(record.level.short_label());
        }
        out.push(']');

        if !record.target.is_empty() {
            out.push_str(" [");
            out.push_str(record.target);
            out.push(']');
        }

        out.push(' ');
        let _ = fmt::write(&mut out, record.message);

        for &(key, value) in record.key_values {
            out.push(' ');
            out.push_str(key);
            out.push('=');
            write_kv_value(&mut out, value);
        }

        out
    }
}

fn write_kv_value(out: &mut String, value: &str) {
    let needs_quotes = value.is_empty()
        || value
            .bytes()
            .any(|b| b <= b' ' || matches!(b, b'"' | b'\\' | b'='));
    if !needs_quotes {
        out.push_str(value);
        return;
    }

    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
}

impl Logger for ConsoleLogger {
    fn is_enabled(&self, level: LogLevel) -> bool {
        level != LogLevel::None && level >= self.min_level
    }

    fn log(&self, record: &LogRecord<'_>) {
        if !self.is_enabled(record.level) {
            return;
        }
        let mut line = self.format_record(record);
        line.push_str(Environment::NEW_LINE);
        if self.use_stderr {
            let _ = dotrs_pal::env::write_stderr_str(&line);
        } else {
            let _ = dotrs_pal::env::write_stdout_str(&line);
        }
    }
}

struct GlobalLoggerSlot {
    initialized: bool,
    logger: Arc<dyn Logger>,
}

static GLOBAL_LOGGER: OnceLock<RwLock<GlobalLoggerSlot>> = OnceLock::new();
static MAX_LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::None as u8);

fn global_slot() -> &'static RwLock<GlobalLoggerSlot> {
    GLOBAL_LOGGER.get_or_init(|| {
        RwLock::new(GlobalLoggerSlot {
            initialized: false,
            logger: Arc::new(NullLogger),
        })
    })
}

fn infer_min_level(logger: &dyn Logger) -> LogLevel {
    const LEVELS: [LogLevel; 6] = [
        LogLevel::Trace,
        LogLevel::Debug,
        LogLevel::Information,
        LogLevel::Warning,
        LogLevel::Error,
        LogLevel::Critical,
    ];
    for lvl in LEVELS {
        if logger.is_enabled(lvl) {
            return lvl;
        }
    }
    LogLevel::None
}

/// グローバルロガーを設定（または上書き）し、最大ログレベルフィルタをそのロガーに合わせて同期更新します。
pub fn set_global_logger(logger: Arc<dyn Logger>) {
    let min_lvl = infer_min_level(&*logger);
    let slot = global_slot();
    let mut guard = slot.write();
    guard.initialized = true;
    guard.logger = logger;
    MAX_LOG_LEVEL.store(min_lvl as u8, Ordering::Release);
}

/// グローバルロガーが未設定の場合のみ 1 回だけ設定します（既に設定済みの場合は渡されたロガーを `Err` で返します）。
pub fn try_set_global_logger(logger: Arc<dyn Logger>) -> Result<(), Arc<dyn Logger>> {
    let slot = global_slot();
    let mut guard = slot.write();
    if guard.initialized {
        return Err(logger);
    }
    let min_lvl = infer_min_level(&*logger);
    guard.initialized = true;
    guard.logger = logger;
    MAX_LOG_LEVEL.store(min_lvl as u8, Ordering::Release);
    Ok(())
}

/// 現在のグローバルロガーへの共有参照を取得します（未設定時は `NullLogger`）。
pub fn global_logger() -> Arc<dyn Logger> {
    Arc::clone(&global_slot().read().logger)
}

/// グローバルログの最小有効レベルフィルタを設定します。
pub fn set_max_log_level(level: LogLevel) {
    MAX_LOG_LEVEL.store(level as u8, Ordering::Release);
}

/// 現在のグローバルログ最小有効レベルフィルタを取得します。
pub fn max_log_level() -> LogLevel {
    LogLevel::from_u8(MAX_LOG_LEVEL.load(Ordering::Acquire))
}

#[inline]
fn passes_global_filter(level: LogLevel) -> bool {
    level != LogLevel::None && (level as u8) >= MAX_LOG_LEVEL.load(Ordering::Acquire)
}

/// 指定された `LogRecord` をグローバルロガーへ出力します。
pub fn log_record(record: &LogRecord<'_>) {
    if !passes_global_filter(record.level) {
        return;
    }
    let logger = global_logger();
    if logger.is_enabled(record.level) {
        logger.log(record);
    }
}

/// 指定されたレベル・ターゲット・メッセージでグローバルロガーへ出力します。
pub fn log(level: LogLevel, target: &str, message: fmt::Arguments<'_>) {
    if !passes_global_filter(level) {
        return;
    }
    let record = LogRecord::new(level, target, message);
    log_record(&record);
}

/// `Trace` レベルのログをグローバルロガーへ出力します。
pub fn log_trace(target: &str, message: fmt::Arguments<'_>) {
    log(LogLevel::Trace, target, message);
}

/// `Debug` レベルのログをグローバルロガーへ出力します。
pub fn log_debug(target: &str, message: fmt::Arguments<'_>) {
    log(LogLevel::Debug, target, message);
}

/// `Information` レベルのログをグローバルロガーへ出力します。
pub fn log_info(target: &str, message: fmt::Arguments<'_>) {
    log(LogLevel::Information, target, message);
}

/// `Warning` レベルのログをグローバルロガーへ出力します。
pub fn log_warn(target: &str, message: fmt::Arguments<'_>) {
    log(LogLevel::Warning, target, message);
}

/// `Error` レベルのログをグローバルロガーへ出力します。
pub fn log_error(target: &str, message: fmt::Arguments<'_>) {
    log(LogLevel::Error, target, message);
}

/// `Critical` レベルのログをグローバルロガーへ出力します。
pub fn log_critical(target: &str, message: fmt::Arguments<'_>) {
    log(LogLevel::Critical, target, message);
}
