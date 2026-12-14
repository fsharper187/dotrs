use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use dotrs_core::System::Convert;

use super::{HttpError, HttpResult, HttpVersion};

/// 特定のヘッダー名に一致する全ヘッダー値のイテレータ
#[derive(Clone, Debug)]
pub struct HeaderValues<'a> {
    iter: core::slice::Iter<'a, (String, String)>,
    name: &'a str,
}

impl<'a> Iterator for HeaderValues<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        for (k, v) in self.iter.by_ref() {
            if k.eq_ignore_ascii_case(self.name) {
                return Some(v.as_str());
            }
        }
        None
    }
}

/// 大文字小文字を区別せず順序と複数値を保持する HTTP ヘッダーコレクション
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpHeaders {
    entries: Vec<(String, String)>,
}

impl HttpHeaders {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 同名ヘッダーを残したまま末尾へ追加します（`Set-Cookie` や `Accept` など複数値に対応）。
    pub fn try_add(&mut self, name: &str, value: &str) -> HttpResult<()> {
        validate_header_name(name)?;
        validate_header_value(value)?;
        self.entries.push((String::from(name), String::from(value)));
        Ok(())
    }

    /// 同名ヘッダーが既に存在する場合は上書きし、存在しない場合は新規追加します。
    pub fn set(&mut self, name: &str, value: &str) -> HttpResult<()> {
        validate_header_name(name)?;
        validate_header_value(value)?;

        let mut replaced = false;
        self.entries.retain_mut(|(k, v)| {
            if k.eq_ignore_ascii_case(name) {
                if !replaced {
                    v.clear();
                    v.push_str(value);
                    replaced = true;
                    true
                } else {
                    false
                }
            } else {
                true
            }
        });

        if !replaced {
            self.entries.push((String::from(name), String::from(value)));
        }
        Ok(())
    }

    /// ヘッダー名（ASCII 大文字小文字非区別）に一致する最初の値を返します。
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// ヘッダー名（ASCII 大文字小文字非区別）に一致するすべての値を返します。
    pub fn get_all<'a>(&'a self, name: &'a str) -> HeaderValues<'a> {
        HeaderValues {
            iter: self.entries.iter(),
            name,
        }
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.entries.len() < before
    }

    pub fn iter(&self) -> core::slice::Iter<'_, (String, String)> {
        self.entries.iter()
    }

    pub fn content_type(&self) -> Option<&str> {
        self.get("Content-Type")
    }

    /// `Content-Length` を検証付きで解析します（矛盾する複数値がある場合はエラーを返します）。
    pub fn content_length(&self) -> HttpResult<Option<u64>> {
        let mut resolved: Option<u64> = None;
        for raw in self.get_all("Content-Length") {
            for part in raw.split(',') {
                let trimmed = part.trim_matches(|c| c == ' ' || c == '\t');
                if trimmed.is_empty() {
                    return Err(HttpError::InvalidHeader("Content-Length の値が空です"));
                }
                let val = trimmed
                    .parse::<u64>()
                    .map_err(|_| HttpError::InvalidHeader("Content-Length の数値が不正です"))?;
                match resolved {
                    None => resolved = Some(val),
                    Some(prev) if prev == val => {}
                    Some(_) => {
                        return Err(HttpError::InvalidHeader(
                            "矛盾する複数の Content-Length ヘッダーが含まれています",
                        ));
                    }
                }
            }
        }
        Ok(resolved)
    }

    /// `Transfer-Encoding` に `chunked` が含まれているかを判定します。
    pub fn is_chunked(&self) -> bool {
        for raw in self.get_all("Transfer-Encoding") {
            for token in raw.split(',') {
                let trimmed = token.trim_matches(|c| c == ' ' || c == '\t');
                if trimmed.eq_ignore_ascii_case("chunked") {
                    return true;
                }
            }
        }
        false
    }

    /// RFC 9112 に従い、このメッセージ完了後に接続を再利用（Keep-Alive）可能かを判定します。
    pub fn keep_alive(&self, version: HttpVersion) -> bool {
        let mut has_keep_alive = false;
        for raw in self.get_all("Connection") {
            for token in raw.split(',') {
                let trimmed = token.trim_matches(|c| c == ' ' || c == '\t');
                if trimmed.eq_ignore_ascii_case("close") {
                    return false;
                }
                if trimmed.eq_ignore_ascii_case("keep-alive") {
                    has_keep_alive = true;
                }
            }
        }
        if version >= HttpVersion::HTTP_11 {
            true
        } else {
            has_keep_alive
        }
    }

    /// `Authorization: Basic <base64(username:password)>` ヘッダーを設定します。
    pub fn set_basic_auth(&mut self, username: &str, password: &str) -> HttpResult<()> {
        let header_val = build_basic_auth_value(username, password)?;
        self.set("Authorization", &header_val)
    }

    /// `Proxy-Authorization: Basic <base64(username:password)>` ヘッダーを設定します。
    pub fn set_proxy_basic_auth(&mut self, username: &str, password: &str) -> HttpResult<()> {
        let header_val = build_basic_auth_value(username, password)?;
        self.set("Proxy-Authorization", &header_val)
    }

    /// `Authorization: Bearer <token>` ヘッダーを設定します。
    pub fn set_bearer_auth(&mut self, token: &str) -> HttpResult<()> {
        if token.is_empty()
            || token
                .as_bytes()
                .iter()
                .any(|&b| b <= 0x20 || b == 0x7F)
        {
            return Err(HttpError::InvalidHeader("Bearer トークンの形式が不正です"));
        }
        let value = format!("Bearer {}", token);
        self.set("Authorization", &value)
    }
}

fn build_basic_auth_value(username: &str, password: &str) -> HttpResult<String> {
    if username.contains(':') {
        return Err(HttpError::InvalidHeader(
            "Basic 認証のユーザー名に ':' は使用できません",
        ));
    }
    if username
        .as_bytes()
        .iter()
        .chain(password.as_bytes().iter())
        .any(|&b| b < 0x20 || b == 0x7F)
    {
        return Err(HttpError::InvalidHeader(
            "Basic 認証の資格情報に制御文字が含まれています",
        ));
    }
    let mut raw = Vec::with_capacity(username.len().saturating_add(1).saturating_add(password.len()));
    raw.extend_from_slice(username.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(password.as_bytes());
    let encoded = Convert::to_base64_string(&raw);
    Ok(format!("Basic {}", encoded))
}

pub(super) fn validate_header_name(name: &str) -> HttpResult<()> {
    if name.is_empty() {
        return Err(HttpError::InvalidHeader("ヘッダー名が空です"));
    }
    let ok = name.as_bytes().iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    });
    if ok {
        Ok(())
    } else {
        Err(HttpError::InvalidHeader(
            "ヘッダー名に使用できない文字が含まれています",
        ))
    }
}

pub(super) fn validate_header_value(value: &str) -> HttpResult<()> {
    let ok = value
        .as_bytes()
        .iter()
        .all(|&b| b == b'\t' || (b >= 0x20 && b != 0x7F));
    if ok {
        Ok(())
    } else {
        Err(HttpError::InvalidHeader(
            "ヘッダー値に改行または制御文字が含まれています",
        ))
    }
}
