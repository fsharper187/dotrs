use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{TomlError, TomlErrorKind, TomlResult};
use crate::options::SerializeOptions;
use crate::path;
use crate::table::TomlTable;
use crate::value::TomlValue;

/// `TomlTable` を TOML v1.0.0 準拠の正規文字列へシリアライズします。
pub fn to_string(table: &TomlTable) -> TomlResult<String> {
    to_string_with(table, &SerializeOptions::default())
}

/// 指定オプションで `TomlTable` を TOML v1.0.0 準拠の正規文字列へシリアライズします。
///
/// 各テーブル階層において「①スカラーおよび非テーブル配列」を先に出力し、
/// 「②サブテーブル `[sub]` およびテーブル配列 `[[items]]`」を後に出力することで、
/// 親キーがサブテーブルへ吸い込まれる事故を構造的に防止します。
pub fn to_string_with(table: &TomlTable, options: &SerializeOptions) -> TomlResult<String> {
    let mut out = String::new();
    let nl = options.line_ending.as_str();
    let mut path_buf: Vec<String> = Vec::new();
    emit_table_section(table, &mut path_buf, false, options, nl, &mut out, 0)?;
    Ok(out)
}

/// 単一 `TomlValue` を TOML v1.0.0 のインライン値リテラル表記へ変換します。
pub(crate) fn format_inline_value(value: &TomlValue, max_depth: usize) -> TomlResult<String> {
    let mut out = String::new();
    write_inline_value(value, &mut out, 0, max_depth)?;
    Ok(out)
}

fn is_array_of_tables(value: &TomlValue) -> bool {
    match value {
        TomlValue::Array(items) if !items.is_empty() => items.iter().all(TomlValue::is_table),
        _ => false,
    }
}

fn emit_table_section(
    table: &TomlTable,
    path_buf: &mut Vec<String>,
    is_array_elem: bool,
    options: &SerializeOptions,
    nl: &str,
    out: &mut String,
    depth: usize,
) -> TomlResult<()> {
    if depth > options.max_depth {
        return Err(TomlError::new(
            TomlErrorKind::QuotaExceeded,
            "シリアライズ時のネスト深度が上限を超過しました",
        ));
    }

    let mut has_pass1 = false;
    let mut has_pass2 = false;
    for (_, val) in table.iter() {
        if val.is_table() || is_array_of_tables(val) {
            has_pass2 = true;
        } else {
            has_pass1 = true;
        }
    }

    let is_root = path_buf.is_empty();
    let emit_header = if is_root {
        false
    } else if is_array_elem {
        true
    } else if options.omit_empty_parent_tables {
        has_pass1 || !has_pass2
    } else {
        true
    };

    if emit_header {
        if !out.is_empty() {
            out.push_str(nl);
        }
        if is_array_elem {
            out.push_str("[[");
            out.push_str(&path::format_dotted_path(path_buf));
            out.push_str("]]");
        } else {
            out.push('[');
            out.push_str(&path::format_dotted_path(path_buf));
            out.push(']');
        }
        out.push_str(nl);
    }

    // Pass 1: スカラー値および通常の値配列（空配列・異種混合配列含む）
    for (key, val) in table.iter() {
        if val.is_table() || is_array_of_tables(val) {
            continue;
        }
        out.push_str(&path::format_key_segment(key));
        out.push_str(" = ");
        write_inline_value(val, out, depth.saturating_add(1), options.max_depth)?;
        out.push_str(nl);
    }

    // Pass 2: サブテーブル [sub] およびテーブル配列 [[items]]
    for (key, val) in table.iter() {
        match val {
            TomlValue::Table(sub) => {
                path_buf.push(key.clone());
                emit_table_section(
                    sub,
                    path_buf,
                    false,
                    options,
                    nl,
                    out,
                    depth.saturating_add(1),
                )?;
                let _ = path_buf.pop();
            }
            TomlValue::Array(items) if is_array_of_tables(val) => {
                path_buf.push(key.clone());
                for elem in items {
                    if let TomlValue::Table(sub) = elem {
                        emit_table_section(
                            sub,
                            path_buf,
                            true,
                            options,
                            nl,
                            out,
                            depth.saturating_add(1),
                        )?;
                    }
                }
                let _ = path_buf.pop();
            }
            _ => {}
        }
    }

    Ok(())
}

fn write_inline_value(
    value: &TomlValue,
    out: &mut String,
    depth: usize,
    max_depth: usize,
) -> TomlResult<()> {
    if depth > max_depth {
        return Err(TomlError::new(
            TomlErrorKind::QuotaExceeded,
            "インライン値シリアライズ時のネスト深度が上限を超過しました",
        ));
    }
    match value {
        TomlValue::String(s) => out.push_str(&path::format_basic_string(s)),
        TomlValue::Integer(n) => out.push_str(&format!("{n}")),
        TomlValue::Float(f) => out.push_str(&format_toml_float(*f)),
        TomlValue::Boolean(b) => out.push_str(if *b { "true" } else { "false" }),
        TomlValue::DateTime(dt) => out.push_str(&dt.to_rfc3339()),
        TomlValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                write_inline_value(item, out, depth.saturating_add(1), max_depth)?;
            }
            out.push(']');
        }
        TomlValue::Table(tbl) => {
            out.push('{');
            if !tbl.is_empty() {
                out.push(' ');
                for (idx, (k, v)) in tbl.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&path::format_key_segment(k));
                    out.push_str(" = ");
                    write_inline_value(v, out, depth.saturating_add(1), max_depth)?;
                }
                out.push(' ');
            }
            out.push('}');
        }
    }
    Ok(())
}

/// 浮動小数点値を TOML 表現へ変換します（整数値の `1.0` も必ず `.0` を補って型維持）。
pub(crate) fn format_toml_float(v: f64) -> String {
    if v.is_nan() {
        return String::from("nan");
    }
    if v.is_infinite() {
        return if v.is_sign_negative() {
            String::from("-inf")
        } else {
            String::from("inf")
        };
    }
    let s = format!("{v}");
    if s.contains(['.', 'e', 'E']) {
        s
    } else {
        format!("{s}.0")
    }
}
