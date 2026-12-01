use crate::time::TimeSpan;

/// 高精度経過時間計測タイマー（.NET の System.Diagnostics.Stopwatch 相当）
#[derive(Clone, Debug, Default)]
pub struct Stopwatch {
    accumulated_nanos: u64,
    start_nanos: Option<u64>,
}

impl Stopwatch {
    pub const fn new() -> Self {
        Self {
            accumulated_nanos: 0,
            start_nanos: None,
        }
    }

    /// インスタンスを作成して即座に計測を開始します（Stopwatch.StartNew 相当）。
    pub fn start_new() -> Self {
        Self {
            accumulated_nanos: 0,
            start_nanos: Some(dotrs_pal::now_nanos()),
        }
    }

    pub fn start(&mut self) {
        if self.start_nanos.is_none() {
            self.start_nanos = Some(dotrs_pal::now_nanos());
        }
    }

    pub fn stop(&mut self) {
        if let Some(started) = self.start_nanos.take() {
            let now = dotrs_pal::now_nanos();
            self.accumulated_nanos = self
                .accumulated_nanos
                .saturating_add(now.saturating_sub(started));
        }
    }

    pub fn reset(&mut self) {
        self.accumulated_nanos = 0;
        self.start_nanos = None;
    }

    pub fn restart(&mut self) {
        self.accumulated_nanos = 0;
        self.start_nanos = Some(dotrs_pal::now_nanos());
    }

    pub const fn is_running(&self) -> bool {
        self.start_nanos.is_some()
    }

    pub fn elapsed_nanos(&self) -> u64 {
        match self.start_nanos {
            Some(started) => {
                let now = dotrs_pal::now_nanos();
                self.accumulated_nanos
                    .saturating_add(now.saturating_sub(started))
            }
            None => self.accumulated_nanos,
        }
    }

    pub fn elapsed_micros(&self) -> i64 {
        (self.elapsed_nanos() / 1_000) as i64
    }

    pub fn elapsed_millis(&self) -> i64 {
        (self.elapsed_nanos() / 1_000_000) as i64
    }

    pub fn elapsed(&self) -> TimeSpan {
        TimeSpan::from_nanos(self.elapsed_nanos() as i128)
    }
}
