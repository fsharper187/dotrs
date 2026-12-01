pub struct Console;

impl Console {
    pub fn write(text: &str) {
        dotrs_pal::write_stdout(text.as_bytes());
    }

    pub fn write_line(text: &str) {
        Self::write(text);
        Self::write("\r\n");
    }
}
