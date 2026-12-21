use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::IO::{Read, Write};

use crate::convert::{FromToml, ToToml};
use crate::doc_model::TomlDocument;
use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::options::{ParseOptions, SerializeOptions};
use crate::parser;
use crate::serializer;
use crate::table::TomlTable;

const READ_CHUNK_SIZE: usize = 4096;

/// `max_bytes` を超過した瞬間に読み取りを打ち切る非ジェネリック UTF-8 読み込みヘルパ
pub(crate) fn read_bounded_string(reader: &mut dyn Read, max_bytes: usize) -> TomlResult<String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_SIZE];
    loop {
        let n = reader.read(&mut chunk).map_err(TomlError::from)?;
        if n == 0 {
            break;
        }
        let Some(slice) = chunk.get(..n) else {
            return Err(TomlError::new(
                TomlErrorKind::Io,
                "リーダーが要求長を超えるバイト数を返しました",
            ));
        };
        let next_len = buf.len().checked_add(n).ok_or_else(|| {
            TomlError::new(
                TomlErrorKind::QuotaExceeded,
                "読み込みバイト数が上限を超過しました",
            )
        })?;
        if next_len > max_bytes {
            return Err(TomlError::new(
                TomlErrorKind::QuotaExceeded,
                "ストリーム読み込み中に max_bytes 上限を超過しました",
            ));
        }
        buf.extend_from_slice(slice);
    }
    String::from_utf8(buf).map_err(|_| {
        TomlError::new(
            TomlErrorKind::InvalidUtf8,
            "入力ストリームが有効な UTF-8 ではありません",
        )
    })
}

fn write_all_str(writer: &mut dyn Write, text: &str) -> TomlResult<()> {
    writer.write_all(text.as_bytes()).map_err(TomlError::from)?;
    writer.flush().map_err(TomlError::from)
}

/// 任意の `Read` ストリームから `TomlTable` を読み込みます（`max_bytes` 事前遮断付き）。
pub fn read_table_from_reader<R: Read>(reader: &mut R) -> TomlResult<TomlTable> {
    read_table_from_reader_with(reader, &ParseOptions::default())
}

/// オプション付きで `Read` ストリームから `TomlTable` を読み込みます。
pub fn read_table_from_reader_with<R: Read>(
    reader: &mut R,
    options: &ParseOptions,
) -> TomlResult<TomlTable> {
    let text = read_bounded_string(reader, options.quota.max_bytes)?;
    parser::parse_with(&text, options)
}

/// `TomlTable` を任意の `Write` ストリームへ書き出します。
pub fn write_table_to_writer<W: Write>(writer: &mut W, table: &TomlTable) -> TomlResult<()> {
    write_table_to_writer_with(writer, table, &SerializeOptions::default())
}

/// オプション付きで `TomlTable` を `Write` ストリームへ書き出します。
pub fn write_table_to_writer_with<W: Write>(
    writer: &mut W,
    table: &TomlTable,
    options: &SerializeOptions,
) -> TomlResult<()> {
    let text = serializer::to_string_with(table, options)?;
    write_all_str(writer, &text)
}

/// 任意の `Read` ストリームから無損失 `TomlDocument` を読み込みます。
pub fn read_document_from_reader<R: Read>(reader: &mut R) -> TomlResult<TomlDocument> {
    read_document_from_reader_with(reader, &ParseOptions::default())
}

/// オプション付きで `Read` ストリームから無損失 `TomlDocument` を読み込みます。
pub fn read_document_from_reader_with<R: Read>(
    reader: &mut R,
    options: &ParseOptions,
) -> TomlResult<TomlDocument> {
    let text = read_bounded_string(reader, options.quota.max_bytes)?;
    TomlDocument::parse_with(&text, options)
}

/// 無損失 `TomlDocument` を任意の `Write` ストリームへ書き出します。
pub fn write_document_to_writer<W: Write>(writer: &mut W, doc: &TomlDocument) -> TomlResult<()> {
    let text = doc.to_toml_string();
    write_all_str(writer, &text)
}

/// 任意の `Read` ストリームから型 `T: FromToml` を読み込みます。
pub fn read_from_reader<T: FromToml, R: Read>(reader: &mut R) -> TomlResult<T> {
    read_from_reader_with(reader, &ParseOptions::default())
}

/// オプション付きで `Read` ストリームから型 `T: FromToml` を読み込みます。
pub fn read_from_reader_with<T: FromToml, R: Read>(
    reader: &mut R,
    options: &ParseOptions,
) -> TomlResult<T> {
    let table = read_table_from_reader_with(reader, options)?;
    T::from_toml(&crate::value::TomlValue::Table(table))
}

/// 型 `T: ToToml` を任意の `Write` ストリームへ書き出します。
pub fn write_to_writer<T: ToToml, W: Write>(writer: &mut W, value: &T) -> TomlResult<()> {
    let text = crate::convert::to_toml_string(value)?;
    write_all_str(writer, &text)
}

#[cfg(feature = "fs")]
mod fs_io {
    use alloc::string::String;
    use dotrs_core::System::IO::{AsPath, BufReader, File};

    use super::read_bounded_string;
    use crate::convert::{FromToml, ToToml};
    use crate::doc_model::TomlDocument;
    use crate::error::{TomlError, TomlErrorKind, TomlResult};
    use crate::options::{ParseOptions, SerializeOptions};
    use crate::parser;
    use crate::serializer;
    use crate::table::TomlTable;

    fn read_file_bounded(path_str: &str, max_bytes: usize) -> TomlResult<String> {
        let file = File::open(path_str).map_err(TomlError::from)?;
        let file_len = file.len().map_err(TomlError::from)?;
        if file_len > (max_bytes as u64) {
            return Err(TomlError::new(
                TomlErrorKind::QuotaExceeded,
                "ファイルサイズが max_bytes 上限を超過しています",
            ));
        }
        let mut reader = BufReader::new(file);
        read_bounded_string(&mut reader, max_bytes)
    }

    /// ファイルから `TomlTable` を読み込みます。
    pub fn read_table_from_file(path: impl AsPath) -> TomlResult<TomlTable> {
        read_table_from_file_with(path, &ParseOptions::default())
    }

    /// オプション付きでファイルから `TomlTable` を読み込みます。
    pub fn read_table_from_file_with(
        path: impl AsPath,
        options: &ParseOptions,
    ) -> TomlResult<TomlTable> {
        let text = read_file_bounded(path.as_path().as_str(), options.quota.max_bytes)?;
        parser::parse_with(&text, options)
    }

    /// `TomlTable` をファイルへ書き出します。
    pub fn write_table_to_file(path: impl AsPath, table: &TomlTable) -> TomlResult<()> {
        write_table_to_file_with(path, table, &SerializeOptions::default())
    }

    /// オプション付きで `TomlTable` をファイルへ書き出します。
    pub fn write_table_to_file_with(
        path: impl AsPath,
        table: &TomlTable,
        options: &SerializeOptions,
    ) -> TomlResult<()> {
        let text = serializer::to_string_with(table, options)?;
        File::write_all_text(path, &text).map_err(TomlError::from)
    }

    /// `TomlTable` を一時ファイル経由で原子的に保存します。
    pub fn write_table_atomic_to_file(path: impl AsPath, table: &TomlTable) -> TomlResult<()> {
        let text = serializer::to_string(table)?;
        File::write_atomic_text(path, &text).map_err(TomlError::from)
    }

    /// ファイルから無損失 `TomlDocument` を読み込みます。
    pub fn read_document_from_file(path: impl AsPath) -> TomlResult<TomlDocument> {
        read_document_from_file_with(path, &ParseOptions::default())
    }

    /// オプション付きでファイルから無損失 `TomlDocument` を読み込みます。
    pub fn read_document_from_file_with(
        path: impl AsPath,
        options: &ParseOptions,
    ) -> TomlResult<TomlDocument> {
        let text = read_file_bounded(path.as_path().as_str(), options.quota.max_bytes)?;
        TomlDocument::parse_with(&text, options)
    }

    /// 無損失 `TomlDocument` をファイルへ書き出します。
    pub fn write_document_to_file(path: impl AsPath, doc: &TomlDocument) -> TomlResult<()> {
        let text = doc.to_toml_string();
        File::write_all_text(path, &text).map_err(TomlError::from)
    }

    /// 無損失 `TomlDocument` を一時ファイル経由で原子的に保存します。
    pub fn write_document_atomic_to_file(path: impl AsPath, doc: &TomlDocument) -> TomlResult<()> {
        let text = doc.to_toml_string();
        File::write_atomic_text(path, &text).map_err(TomlError::from)
    }

    /// ファイルから型 `T: FromToml` を読み込みます。
    pub fn read_from_file<T: FromToml>(path: impl AsPath) -> TomlResult<T> {
        read_from_file_with(path, &ParseOptions::default())
    }

    /// オプション付きでファイルから型 `T: FromToml` を読み込みます。
    pub fn read_from_file_with<T: FromToml>(
        path: impl AsPath,
        options: &ParseOptions,
    ) -> TomlResult<T> {
        let table = read_table_from_file_with(path, options)?;
        T::from_toml(&crate::value::TomlValue::Table(table))
    }

    /// 型 `T: ToToml` をファイルへ書き出します。
    pub fn write_to_file<T: ToToml>(path: impl AsPath, value: &T) -> TomlResult<()> {
        let text = crate::convert::to_toml_string(value)?;
        File::write_all_text(path, &text).map_err(TomlError::from)
    }
}

#[cfg(feature = "fs")]
pub use fs_io::{
    read_document_from_file, read_document_from_file_with, read_from_file, read_from_file_with,
    read_table_from_file, read_table_from_file_with, write_document_atomic_to_file,
    write_document_to_file, write_table_atomic_to_file, write_table_to_file,
    write_table_to_file_with, write_to_file,
};
