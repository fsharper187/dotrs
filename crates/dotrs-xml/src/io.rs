use dotrs_core::System::IO::{Read, Write};

use crate::error::{XmlError, XmlResult};
use crate::options::{SaveOptions, XmlEncoding, XmlReaderSettings};
use crate::reader_ops::read_bounded_bytes;
use crate::xdoc::XDocument;

fn write_all_bytes(writer: &mut dyn Write, bytes: &[u8]) -> XmlResult<()> {
    writer.write_all(bytes).map_err(XmlError::from)?;
    writer.flush().map_err(XmlError::from)
}

/// 任意の `Read` ストリームから `XDocument` を読み込みます。
pub fn read_from<R: Read>(reader: &mut R) -> XmlResult<XDocument> {
    read_from_with_settings(reader, &XmlReaderSettings::default())
}

/// 設定付きで `Read` ストリームから `XDocument` を読み込みます。
pub fn read_from_with_settings<R: Read>(
    reader: &mut R,
    settings: &XmlReaderSettings,
) -> XmlResult<XDocument> {
    let bytes = read_bounded_bytes(reader, settings.quota.max_characters_in_document)?;
    XDocument::load_bytes_with_settings(&bytes, settings)
}

/// 任意の `Read` ストリームから無損失モードで `XDocument` を読み込みます。
pub fn read_lossless_from<R: Read>(reader: &mut R) -> XmlResult<XDocument> {
    let settings = XmlReaderSettings::default();
    let bytes = read_bounded_bytes(reader, settings.quota.max_characters_in_document)?;
    XDocument::load_bytes_lossless_with_settings(&bytes, &settings)
}

/// `XDocument` を任意の `Write` ストリームへ書き出します（既定 UTF-8・`SaveOptions::None`）。
pub fn write_to<W: Write>(writer: &mut W, doc: &XDocument) -> XmlResult<()> {
    write_to_with_options(writer, doc, SaveOptions::None, XmlEncoding::Utf8)
}

/// オプション・エンコーディング指定付きで `XDocument` を `Write` ストリームへ書き出します。
pub fn write_to_with_options<W: Write>(
    writer: &mut W,
    doc: &XDocument,
    options: SaveOptions,
    encoding: XmlEncoding,
) -> XmlResult<()> {
    let bytes = doc.to_xml_bytes(encoding, options)?;
    write_all_bytes(writer, &bytes)
}

/// 無損失保持モデルを元の BOM・エンコーディングを保ったまま `Write` ストリームへ書き出します。
pub fn write_lossless_to<W: Write>(writer: &mut W, doc: &XDocument) -> XmlResult<()> {
    let bytes = doc.to_lossless_bytes()?;
    write_all_bytes(writer, &bytes)
}

#[cfg(feature = "fs")]
mod fs_io {
    use alloc::vec::Vec;
    use dotrs_core::System::IO::{AsPath, BufReader, File};

    use crate::error::{XmlError, XmlErrorKind, XmlResult};
    use crate::options::{SaveOptions, XmlEncoding, XmlReaderSettings};
    use crate::reader_ops::read_bounded_bytes;
    use crate::xdoc::XDocument;

    fn read_file_bytes_bounded(path_str: &str, max_chars: usize) -> XmlResult<Vec<u8>> {
        let file = File::open(path_str).map_err(XmlError::from)?;
        let len = file.len().map_err(XmlError::from)?;
        let byte_limit = if max_chars == 0 {
            0
        } else {
            max_chars.saturating_mul(4).saturating_add(4)
        };
        if byte_limit > 0 && len > (byte_limit as u64) {
            return Err(XmlError::new(
                XmlErrorKind::QuotaExceeded,
                "ファイルサイズが上限クォータを超過しています",
            ));
        }
        let mut reader = BufReader::new(file);
        read_bounded_bytes(&mut reader, max_chars)
    }

    /// ファイルから自動文字コード判別付きで `XDocument` を読み込みます。
    pub fn load_file(path: impl AsPath) -> XmlResult<XDocument> {
        load_file_with_settings(path, &XmlReaderSettings::default())
    }

    /// 設定付きでファイルから `XDocument` を読み込みます。
    pub fn load_file_with_settings(
        path: impl AsPath,
        settings: &XmlReaderSettings,
    ) -> XmlResult<XDocument> {
        let bytes = read_file_bytes_bounded(
            path.as_path().as_str(),
            settings.quota.max_characters_in_document,
        )?;
        XDocument::load_bytes_with_settings(&bytes, settings)
    }

    /// ファイルから無損失モードで `XDocument` を読み込みます。
    pub fn load_file_lossless(path: impl AsPath) -> XmlResult<XDocument> {
        let settings = XmlReaderSettings::default();
        let bytes = read_file_bytes_bounded(
            path.as_path().as_str(),
            settings.quota.max_characters_in_document,
        )?;
        XDocument::load_bytes_lossless_with_settings(&bytes, &settings)
    }

    /// `XDocument` をファイルへ整形保存します（UTF-8・`SaveOptions::None`）。
    pub fn save_file(path: impl AsPath, doc: &XDocument) -> XmlResult<()> {
        save_file_with_encoding(path, doc, XmlEncoding::Utf8, SaveOptions::None)
    }

    /// `SaveOptions` 指定付きで `XDocument` をファイルへ保存します（UTF-8）。
    pub fn save_file_with_options(
        path: impl AsPath,
        doc: &XDocument,
        options: SaveOptions,
    ) -> XmlResult<()> {
        save_file_with_encoding(path, doc, XmlEncoding::Utf8, options)
    }

    /// エンコーディングと `SaveOptions` を指定してファイルへ保存します。
    pub fn save_file_with_encoding(
        path: impl AsPath,
        doc: &XDocument,
        encoding: XmlEncoding,
        options: SaveOptions,
    ) -> XmlResult<()> {
        let bytes = doc.to_xml_bytes(encoding, options)?;
        File::write_all_bytes(path, &bytes).map_err(XmlError::from)
    }

    /// `XDocument` を一時ファイル経由で原子的に保存します。
    pub fn save_atomic_file(path: impl AsPath, doc: &XDocument) -> XmlResult<()> {
        let bytes = doc.to_xml_bytes(XmlEncoding::Utf8, SaveOptions::None)?;
        File::write_atomic(path, &bytes).map_err(XmlError::from)
    }

    /// 無損失保持モデルを元の BOM・エンコーディングを保ったままファイルへ保存します。
    pub fn save_file_lossless(path: impl AsPath, doc: &XDocument) -> XmlResult<()> {
        let bytes = doc.to_lossless_bytes()?;
        File::write_all_bytes(path, &bytes).map_err(XmlError::from)
    }

    /// 無損失保持モデルを元の BOM・エンコーディングを保ったまま原子的に保存します。
    pub fn save_atomic_file_lossless(path: impl AsPath, doc: &XDocument) -> XmlResult<()> {
        let bytes = doc.to_lossless_bytes()?;
        File::write_atomic(path, &bytes).map_err(XmlError::from)
    }
}

#[cfg(feature = "fs")]
pub use fs_io::{
    load_file, load_file_lossless, load_file_with_settings, save_atomic_file,
    save_atomic_file_lossless, save_file, save_file_lossless, save_file_with_encoding,
    save_file_with_options,
};
