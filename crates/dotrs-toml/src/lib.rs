#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod convert;
mod datetime;
mod doc_decor;
mod doc_edit;
mod doc_model;
mod doc_parser;
mod error;
mod io;
mod lexer;
mod lexer_str;
mod number;
mod options;
mod parser;
mod path;
mod scope;
mod serializer;
mod table;
mod value;

pub use crate::convert::{
    FromToml, ToToml, TomlTableDecoder, from_str, from_str_with, to_toml_string,
};
pub use crate::datetime::{TomlDate, TomlDateTime, TomlOffset, TomlTime};
pub use crate::doc_model::TomlDocument;
pub use crate::error::{TomlError, TomlErrorKind, TomlResult};
#[cfg(feature = "fs")]
pub use crate::io::{
    read_document_from_file, read_document_from_file_with, read_from_file, read_from_file_with,
    read_table_from_file, read_table_from_file_with, write_document_atomic_to_file,
    write_document_to_file, write_table_atomic_to_file, write_table_to_file,
    write_table_to_file_with, write_to_file,
};
pub use crate::io::{
    read_document_from_reader, read_document_from_reader_with, read_from_reader,
    read_from_reader_with, read_table_from_reader, read_table_from_reader_with,
    write_document_to_writer, write_table_to_writer, write_table_to_writer_with, write_to_writer,
};
pub use crate::options::{
    BomPolicy, LeapSecondPolicy, LineEnding, ParseOptions, SerializeOptions, TomlQuota, TomlVersion,
};
pub use crate::parser::{parse, parse_with};
pub use crate::serializer::{to_string, to_string_with};
pub use crate::table::TomlTable;
pub use crate::value::{TomlValue, TomlValueKind};

/// `.NET` 互換の名前空間階層
pub mod System {
    /// テキストおよび構造化テキストフォーマットを提供する名前空間
    pub mod Text {
        /// TOML パーサ・シリアライザ・無損失ドキュメント型を提供します。
        pub mod Toml {
            pub use crate::convert::{
                FromToml, ToToml, TomlTableDecoder, from_str, from_str_with, to_toml_string,
            };
            pub use crate::datetime::{TomlDate, TomlDateTime, TomlOffset, TomlTime};
            pub use crate::doc_model::TomlDocument;
            pub use crate::error::{TomlError, TomlErrorKind, TomlResult};
            #[cfg(feature = "fs")]
            pub use crate::io::{
                read_document_from_file, read_document_from_file_with, read_from_file,
                read_from_file_with, read_table_from_file, read_table_from_file_with,
                write_document_atomic_to_file, write_document_to_file, write_table_atomic_to_file,
                write_table_to_file, write_table_to_file_with, write_to_file,
            };
            pub use crate::io::{
                read_document_from_reader, read_document_from_reader_with, read_from_reader,
                read_from_reader_with, read_table_from_reader, read_table_from_reader_with,
                write_document_to_writer, write_table_to_writer, write_table_to_writer_with,
                write_to_writer,
            };
            pub use crate::options::{
                BomPolicy, LeapSecondPolicy, LineEnding, ParseOptions, SerializeOptions, TomlQuota,
                TomlVersion,
            };
            pub use crate::parser::{parse, parse_with};
            pub use crate::serializer::{to_string, to_string_with};
            pub use crate::table::TomlTable;
            pub use crate::value::{TomlValue, TomlValueKind};
        }
    }
}

/// よく利用される型・関数の一括再公開モジュール
pub mod prelude {
    pub use crate::System::Text::Toml::{
        BomPolicy, FromToml, LeapSecondPolicy, LineEnding, ParseOptions, SerializeOptions, ToToml,
        TomlDate, TomlDateTime, TomlDocument, TomlError, TomlErrorKind, TomlOffset, TomlQuota,
        TomlResult, TomlTable, TomlTableDecoder, TomlTime, TomlValue, TomlValueKind, TomlVersion,
        from_str, from_str_with, parse, parse_with, read_document_from_reader,
        read_document_from_reader_with, read_from_reader, read_from_reader_with,
        read_table_from_reader, read_table_from_reader_with, to_string, to_string_with,
        to_toml_string, write_document_to_writer, write_table_to_writer,
        write_table_to_writer_with, write_to_writer,
    };
    #[cfg(feature = "fs")]
    pub use crate::System::Text::Toml::{
        read_document_from_file, read_document_from_file_with, read_from_file, read_from_file_with,
        read_table_from_file, read_table_from_file_with, write_document_atomic_to_file,
        write_document_to_file, write_table_atomic_to_file, write_table_to_file,
        write_table_to_file_with, write_to_file,
    };
}
