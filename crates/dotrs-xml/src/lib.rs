#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]

extern crate alloc;

mod char_rules;
mod convert;
mod convert_model;
mod dtd;
mod encoding_io;
mod entity;
mod error;
mod io;
mod namespace;
mod options;
mod path;
mod reader;
mod reader_lex;
mod reader_ops;
mod writer;
mod writer_esc;
mod xdoc;
mod xdoc_builder;
mod xdoc_edit;
mod xdoc_format;
mod xdoc_lossless;
mod xdoc_lossless_parse;
mod xelem;
mod xname;

pub use crate::System::Xml;
pub use crate::convert::XmlConvert;
pub use crate::convert_model::{FromXml, ToXml, XmlElementDecoder, from_xml_str, to_xml_string};
pub use crate::error::{XmlError, XmlErrorKind, XmlResult};
#[cfg(feature = "fs")]
pub use crate::io::{
    load_file, load_file_lossless, load_file_with_settings, save_atomic_file,
    save_atomic_file_lossless, save_file, save_file_lossless, save_file_with_encoding,
    save_file_with_options,
};
pub use crate::io::{
    read_from, read_from_with_settings, read_lossless_from, write_lossless_to, write_to,
    write_to_with_options,
};
pub use crate::namespace::{XML_NS_URI, XMLNS_URI};
pub use crate::options::{
    BomPolicy, ConformanceLevel, DtdPolicy, SaveOptions, XmlEncoding, XmlNodeType, XmlQuota,
    XmlReaderSettings, XmlSpace, XmlWriterSettings,
};
pub use crate::path::{
    XPathExpr, XmlNamespaceMap, select_elements, select_elements_with_ns, select_first_element,
    select_first_element_with_ns, select_values, select_values_with_ns,
};
pub use crate::reader::{XmlAttribute, XmlReader};
pub use crate::writer::XmlWriter;
pub use crate::xdoc::{XDeclaration, XDocument};
pub use crate::xelem::{XAttribute, XDocumentType, XElement, XNode};
pub use crate::xname::{XName, XNamespace};

/// `.NET` 互換の名前空間階層
pub mod System {
    /// W3C XML 1.0 第 5 版および Namespaces in XML 1.0 準拠の単一統合 XML 名前空間
    pub mod Xml {
        pub use crate::convert::XmlConvert;
        pub use crate::convert_model::{
            FromXml, ToXml, XmlElementDecoder, from_xml_str, to_xml_string,
        };
        pub use crate::error::{XmlError, XmlErrorKind, XmlResult};
        #[cfg(feature = "fs")]
        pub use crate::io::{
            load_file, load_file_lossless, load_file_with_settings, save_atomic_file,
            save_atomic_file_lossless, save_file, save_file_lossless, save_file_with_encoding,
            save_file_with_options,
        };
        pub use crate::io::{
            read_from, read_from_with_settings, read_lossless_from, write_lossless_to, write_to,
            write_to_with_options,
        };
        pub use crate::namespace::{XML_NS_URI, XMLNS_URI};
        pub use crate::options::{
            BomPolicy, ConformanceLevel, DtdPolicy, SaveOptions, XmlEncoding, XmlNodeType,
            XmlQuota, XmlReaderSettings, XmlSpace, XmlWriterSettings,
        };
        pub use crate::path::{
            XPathExpr, XmlNamespaceMap, select_elements, select_elements_with_ns,
            select_first_element, select_first_element_with_ns, select_values,
            select_values_with_ns,
        };
        pub use crate::reader::{XmlAttribute, XmlReader};
        pub use crate::writer::XmlWriter;
        pub use crate::xdoc::{XDeclaration, XDocument};
        pub use crate::xelem::{XAttribute, XDocumentType, XElement, XNode};
        pub use crate::xname::{XName, XNamespace};
    }
}

/// よく利用される型・トレイト・関数の一括再公開モジュール
pub mod prelude {
    pub use crate::System::Xml;
    pub use crate::System::Xml::{
        BomPolicy, ConformanceLevel, DtdPolicy, FromXml, SaveOptions, ToXml, XAttribute,
        XDeclaration, XDocument, XDocumentType, XElement, XML_NS_URI, XMLNS_URI, XName, XNamespace,
        XNode, XPathExpr, XmlAttribute, XmlConvert, XmlElementDecoder, XmlEncoding, XmlError,
        XmlErrorKind, XmlNamespaceMap, XmlNodeType, XmlQuota, XmlReader, XmlReaderSettings,
        XmlResult, XmlSpace, XmlWriter, XmlWriterSettings, from_xml_str, read_from,
        read_from_with_settings, read_lossless_from, select_elements, select_elements_with_ns,
        select_first_element, select_first_element_with_ns, select_values, select_values_with_ns,
        to_xml_string, write_lossless_to, write_to, write_to_with_options,
    };
    #[cfg(feature = "fs")]
    pub use crate::System::Xml::{
        load_file, load_file_lossless, load_file_with_settings, save_atomic_file,
        save_atomic_file_lossless, save_file, save_file_lossless, save_file_with_encoding,
        save_file_with_options,
    };
}
