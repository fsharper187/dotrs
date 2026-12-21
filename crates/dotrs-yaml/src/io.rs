use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::IO::{Read, Write};

use crate::char_rules::check_non_utf8_bom;
use crate::error::{YamlError, YamlErrorKind, YamlResult};
use crate::options::{YamlEmitOptions, YamlParseOptions};
use crate::parser_block;
use crate::serializer;
use crate::value::YamlValue;

const READ_CHUNK_SIZE: usize = 4096;

/// `max_input_bytes` を超過した瞬間に読み取りを打ち切る非ジェネリック UTF-8 読み込みヘルパ
pub(crate) fn read_bounded_string(
    reader: &mut dyn Read,
    max_input_bytes: usize,
) -> YamlResult<String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_SIZE];
    loop {
        let n = reader.read(&mut chunk).map_err(YamlError::from)?;
        if n == 0 {
            break;
        }
        let Some(slice) = chunk.get(..n) else {
            return Err(YamlError::new(
                YamlErrorKind::Io,
                "リーダーが要求長を超えるバイト数を返しました",
            ));
        };
        let next_len = buf.len().checked_add(n).ok_or_else(|| {
            YamlError::new(
                YamlErrorKind::QuotaExceeded,
                "読み込みバイト数がオーバーフローしました",
            )
        })?;
        if next_len > max_input_bytes {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                "ストリーム読み込み中に max_input_bytes 上限を超過しました",
            ));
        }
        buf.extend_from_slice(slice);
        if buf.len() >= 2 && buf.len() <= 4 {
            check_non_utf8_bom(&buf)?;
        }
    }
    check_non_utf8_bom(&buf)?;
    String::from_utf8(buf).map_err(|_| {
        YamlError::new(
            YamlErrorKind::InvalidUtf8,
            "入力ストリームが有効な UTF-8 ではありません",
        )
    })
}

pub(crate) fn write_all_str(writer: &mut dyn Write, text: &str) -> YamlResult<()> {
    writer.write_all(text.as_bytes()).map_err(YamlError::from)?;
    writer.flush().map_err(YamlError::from)
}

/// 任意の `Read` ストリームから単一 `YamlValue` を読み込みます。
pub fn read_from<R: Read>(reader: &mut R) -> YamlResult<YamlValue> {
    read_from_with_options(reader, &YamlParseOptions::default())
}

/// オプション付きで `Read` ストリームから単一 `YamlValue` を読み込みます。
pub fn read_from_with_options<R: Read>(
    reader: &mut R,
    options: &YamlParseOptions,
) -> YamlResult<YamlValue> {
    let text = read_bounded_string(reader, options.quota.max_input_bytes)?;
    parser_block::parse_with_options(&text, options)
}

/// 任意の `Read` ストリームからマルチドキュメントを読み込みます。
pub fn read_all_from<R: Read>(reader: &mut R) -> YamlResult<Vec<YamlValue>> {
    read_all_from_with_options(reader, &YamlParseOptions::default())
}

/// オプション付きで `Read` ストリームからマルチドキュメントを読み込みます。
pub fn read_all_from_with_options<R: Read>(
    reader: &mut R,
    options: &YamlParseOptions,
) -> YamlResult<Vec<YamlValue>> {
    let text = read_bounded_string(reader, options.quota.max_input_bytes)?;
    parser_block::parse_all_with_options(&text, options)
}

/// 単一 `YamlValue` を任意の `Write` ストリームへ書き出します。
pub fn write_to<W: Write>(writer: &mut W, value: &YamlValue) -> YamlResult<()> {
    write_to_with_options(writer, value, &YamlEmitOptions::default())
}

/// オプション付きで単一 `YamlValue` を `Write` ストリームへ書き出します。
pub fn write_to_with_options<W: Write>(
    writer: &mut W,
    value: &YamlValue,
    options: &YamlEmitOptions,
) -> YamlResult<()> {
    let text = serializer::to_string_with_options(value, options)?;
    write_all_str(writer, &text)
}

/// マルチドキュメントを任意の `Write` ストリームへ書き出します。
pub fn write_all_to<W: Write>(writer: &mut W, docs: &[YamlValue]) -> YamlResult<()> {
    write_all_to_with_options(writer, docs, &YamlEmitOptions::default())
}

/// オプション付きでマルチドキュメントを `Write` ストリームへ書き出します。
pub fn write_all_to_with_options<W: Write>(
    writer: &mut W,
    docs: &[YamlValue],
    options: &YamlEmitOptions,
) -> YamlResult<()> {
    let text = serializer::to_string_all_with_options(docs, options)?;
    write_all_str(writer, &text)
}

#[cfg(feature = "fs")]
mod fs_io {
    use alloc::string::String;
    use alloc::vec::Vec;
    use dotrs_core::System::IO::{AsPath, BufReader, File};

    use super::read_bounded_string;
    use crate::error::{YamlError, YamlErrorKind, YamlResult};
    use crate::options::{YamlEmitOptions, YamlParseOptions};
    use crate::parser_block;
    use crate::serializer;
    use crate::value::YamlValue;

    pub(crate) fn read_file_bounded(path_str: &str, max_input_bytes: usize) -> YamlResult<String> {
        let file = File::open(path_str).map_err(YamlError::from)?;
        let file_len = file.len().map_err(YamlError::from)?;
        if file_len > (max_input_bytes as u64) {
            return Err(YamlError::new(
                YamlErrorKind::QuotaExceeded,
                "ファイルサイズが max_input_bytes 上限を超過しています",
            ));
        }
        let mut reader = BufReader::new(file);
        read_bounded_string(&mut reader, max_input_bytes)
    }

    /// ファイルから単一 `YamlValue` を読み込みます。
    pub fn load_file(path: impl AsPath) -> YamlResult<YamlValue> {
        load_file_with_options(path, &YamlParseOptions::default())
    }

    /// オプション付きでファイルから単一 `YamlValue` を読み込みます。
    pub fn load_file_with_options(
        path: impl AsPath,
        options: &YamlParseOptions,
    ) -> YamlResult<YamlValue> {
        let text = read_file_bounded(path.as_path().as_str(), options.quota.max_input_bytes)?;
        parser_block::parse_with_options(&text, options)
    }

    /// ファイルからマルチドキュメントを読み込みます。
    pub fn load_all_file(path: impl AsPath) -> YamlResult<Vec<YamlValue>> {
        load_all_file_with_options(path, &YamlParseOptions::default())
    }

    /// オプション付きでファイルからマルチドキュメントを読み込みます。
    pub fn load_all_file_with_options(
        path: impl AsPath,
        options: &YamlParseOptions,
    ) -> YamlResult<Vec<YamlValue>> {
        let text = read_file_bounded(path.as_path().as_str(), options.quota.max_input_bytes)?;
        parser_block::parse_all_with_options(&text, options)
    }

    /// 単一 `YamlValue` をファイルへ書き出します。
    pub fn save_file(path: impl AsPath, value: &YamlValue) -> YamlResult<()> {
        save_file_with_options(path, value, &YamlEmitOptions::default())
    }

    /// オプション付きで単一 `YamlValue` をファイルへ書き出します。
    pub fn save_file_with_options(
        path: impl AsPath,
        value: &YamlValue,
        options: &YamlEmitOptions,
    ) -> YamlResult<()> {
        let text = serializer::to_string_with_options(value, options)?;
        File::write_all_text(path, &text).map_err(YamlError::from)
    }

    /// マルチドキュメントをファイルへ書き出します。
    pub fn save_all_file(path: impl AsPath, docs: &[YamlValue]) -> YamlResult<()> {
        save_all_file_with_options(path, docs, &YamlEmitOptions::default())
    }

    /// オプション付きでマルチドキュメントをファイルへ書き出します。
    pub fn save_all_file_with_options(
        path: impl AsPath,
        docs: &[YamlValue],
        options: &YamlEmitOptions,
    ) -> YamlResult<()> {
        let text = serializer::to_string_all_with_options(docs, options)?;
        File::write_all_text(path, &text).map_err(YamlError::from)
    }

    /// 単一 `YamlValue` を一時ファイル経由で原子的に保存します。
    pub fn save_atomic_file(path: impl AsPath, value: &YamlValue) -> YamlResult<()> {
        let text = serializer::to_string(value)?;
        File::write_atomic_text(path, &text).map_err(YamlError::from)
    }
}

#[cfg(feature = "fs")]
pub(crate) use fs_io::read_file_bounded;
#[cfg(feature = "fs")]
pub use fs_io::{
    load_all_file, load_all_file_with_options, load_file, load_file_with_options, save_all_file,
    save_all_file_with_options, save_atomic_file, save_file, save_file_with_options,
};
