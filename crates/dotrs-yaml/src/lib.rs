#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod char_rules;
mod convert;
mod datetime;
mod doc_decor;
mod doc_edit;
mod doc_emit;
mod doc_model;
mod doc_parser;
mod doc_parser_flow;
mod error;
mod io;
mod mapping;
mod options;
mod parser_block;
mod parser_block_machine;
mod parser_flow;
mod path;
mod resolver;
mod scalar_block;
mod scalar_eval;
mod scalar_lex;
mod scanner;
mod serializer;
mod value;

pub use crate::System::Text::Yaml;
pub use crate::convert::{
    FromYaml, ToYaml, YamlMappingDecoder, from_str, from_str_with_options, to_yaml_string,
    to_yaml_string_with_options,
};
pub use crate::datetime::{YamlDate, YamlDateTime, YamlOffset, YamlTime};
pub use crate::doc_model::{YamlDocument, YamlDocumentStream};
pub use crate::error::{YamlError, YamlErrorKind, YamlResult};
#[cfg(feature = "fs")]
pub use crate::io::{
    load_all_file, load_all_file_with_options, load_file, load_file_with_options, save_all_file,
    save_all_file_with_options, save_atomic_file, save_file, save_file_with_options,
};
pub use crate::io::{
    read_all_from, read_all_from_with_options, read_from, read_from_with_options, write_all_to,
    write_all_to_with_options, write_to, write_to_with_options,
};
pub use crate::mapping::YamlMapping;
pub use crate::options::{
    BomPolicy, DuplicateKeyPolicy, LineEnding, MergeKeyPolicy, QuotePolicy, UnknownTagPolicy,
    YamlEmitOptions, YamlParseOptions, YamlQuota, YamlSchema,
};
pub use crate::parser_block::{parse, parse_all, parse_all_with_options, parse_with_options};
pub use crate::serializer::{
    to_string, to_string_all, to_string_all_with_options, to_string_with_options,
};
pub use crate::value::{YamlTagged, YamlValue, YamlValueKind};

/// `.NET` 互換の名前空間階層
pub mod System {
    /// テキストおよび構造化テキストフォーマットを提供する名前空間
    pub mod Text {
        /// YAML 1.2.2 パーサ・シリアライザ・無損失ドキュメント型を提供します。
        pub mod Yaml {
            pub use crate::convert::{
                FromYaml, ToYaml, YamlMappingDecoder, from_str, from_str_with_options,
                to_yaml_string, to_yaml_string_with_options,
            };
            pub use crate::datetime::{YamlDate, YamlDateTime, YamlOffset, YamlTime};
            pub use crate::doc_model::{YamlDocument, YamlDocumentStream};
            pub use crate::error::{YamlError, YamlErrorKind, YamlResult};
            #[cfg(feature = "fs")]
            pub use crate::io::{
                load_all_file, load_all_file_with_options, load_file, load_file_with_options,
                save_all_file, save_all_file_with_options, save_atomic_file, save_file,
                save_file_with_options,
            };
            pub use crate::io::{
                read_all_from, read_all_from_with_options, read_from, read_from_with_options,
                write_all_to, write_all_to_with_options, write_to, write_to_with_options,
            };
            pub use crate::mapping::YamlMapping;
            pub use crate::options::{
                BomPolicy, DuplicateKeyPolicy, LineEnding, MergeKeyPolicy, QuotePolicy,
                UnknownTagPolicy, YamlEmitOptions, YamlParseOptions, YamlQuota, YamlSchema,
            };
            pub use crate::parser_block::{
                parse, parse_all, parse_all_with_options, parse_with_options,
            };
            pub use crate::serializer::{
                to_string, to_string_all, to_string_all_with_options, to_string_with_options,
            };
            pub use crate::value::{YamlTagged, YamlValue, YamlValueKind};
        }
    }
}

/// よく利用される型・関数の一括再公開モジュール
pub mod prelude {
    pub use crate::System::Text::Yaml;
    pub use crate::System::Text::Yaml::{
        BomPolicy, DuplicateKeyPolicy, FromYaml, LineEnding, MergeKeyPolicy, QuotePolicy, ToYaml,
        UnknownTagPolicy, YamlDate, YamlDateTime, YamlDocument, YamlDocumentStream,
        YamlEmitOptions, YamlError, YamlErrorKind, YamlMapping, YamlMappingDecoder, YamlOffset,
        YamlParseOptions, YamlQuota, YamlResult, YamlSchema, YamlTagged, YamlTime, YamlValue,
        YamlValueKind, from_str, from_str_with_options, parse, parse_all, parse_all_with_options,
        parse_with_options, read_all_from, read_all_from_with_options, read_from,
        read_from_with_options, to_string, to_string_all, to_string_all_with_options,
        to_string_with_options, to_yaml_string, to_yaml_string_with_options, write_all_to,
        write_all_to_with_options, write_to, write_to_with_options,
    };
    #[cfg(feature = "fs")]
    pub use crate::System::Text::Yaml::{
        load_all_file, load_all_file_with_options, load_file, load_file_with_options,
        save_all_file, save_all_file_with_options, save_atomic_file, save_file,
        save_file_with_options,
    };
}
