use crate::env::Environment;

pub struct Console;

impl Console {
    pub fn write(text: &str) {
        let _ = dotrs_pal::env::write_stdout_str(text);
    }

    pub fn write_line(text: &str) {
        Self::write(text);
        Self::write(Environment::NEW_LINE);
    }
}
