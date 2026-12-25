# Third-Party Notices and Attributions

`dotrs` は外部クレート（crates.io 等）への依存ゼロ、`#![no_std]` + `core`/`alloc` のみで構築された独自標準ライブラリです。
本リポジトリに含まれるアルゴリズム・状態遷移・定数データテーブルはすべて公開標準仕様および MIT 互換ライセンス（Unicode License v3 / CC0 / MIT）に厳格限定して生成・実装されており、**GPL / LGPL / AGPL / MPL 等のコピーレフト系ライセンスに由来するコードおよびテーブルは一切含まれていません。**

---

## 1. Unicode Character Database (UCD) & Unicode Mapping Data

以下の公開データファイルをもとに、定数テーブル生成ツール（`tools/gen-tables`）を用いて表示幅テーブルおよび CP932 変換テーブルを生成しています。

- **対象データ:**
  - `EastAsianWidth.txt` (Unicode 16.0.0 / UAX #11 East Asian Width)
  - `UnicodeData.txt` (Unicode 16.0.0)
  - `CP932.TXT` (`https://www.unicode.org/Public/MAPPINGS/VENDORS/MICSFT/WINDOWS/CP932.TXT`)
- **生成先モジュール:**
  - `crates/dotrs-core/src/text/width/tables.rs`
  - `crates/dotrs-core/src/text/encoding/tables/jis_dec.rs`
  - `crates/dotrs-core/src/text/encoding/tables/jis_enc_lo.rs`
  - `crates/dotrs-core/src/text/encoding/tables/jis_enc_hi.rs`
- **著作権表示:**
  - `Copyright © 1991-2026 Unicode, Inc.`
- **ライセンス (UNICODE LICENSE V3):**

```text
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2026 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either
(a) this copyright and permission notice appear with all copies of the
Data Files or Software, or
(b) this copyright and permission notice appear in associated
Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS
NOTICE BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL
DAMAGES, OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF
THE DATA FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
```

---

## 2. ICU Character Set Mapping Tables (`ibm-930` / `ibm-939`)

EBCDIC 日本語コードページ（`Cp930` / `Cp939`、CCSID 290 / 1027 / 300）の 2 段定数ページテーブル生成において、ICU 公式マッピングテーブル（精度タグ `|0`, `|1`, `|3`）を参照しています。

- **対象データ:**
  - `ibm-930_P120-1999.ucm` (`unicode-org/icu`)
  - `ibm-939_P120-1999.ucm` (`unicode-org/icu`)
- **生成先モジュール:**
  - `crates/dotrs-core/src/text/encoding/tables/ebcdic_sbcs.rs`
  - `crates/dotrs-core/src/text/encoding/tables/ebcdic_dbcs_dec.rs`
  - `crates/dotrs-core/src/text/encoding/tables/ebcdic_dbcs_enc.rs`
- **著作権表示:**
  - `Copyright (C) 2016 and later: Unicode, Inc. and others.`
  - `Copyright (C) 1995-2007, International Business Machines Corporation and others. All Rights Reserved.`
- **ライセンス:**
  - Unicode License v3（上記 §1 に記載の全文に準拠）

---

## 3. WHATWG Encoding Standard

`Shift_JIS`・`EUC-JP`・`ISO-2022-JP` のデコード／エンコードアルゴリズム（ポインタ計算、ASCII トレイルバイト再解釈、JIS X 0208 / JIS X 0212 インデックス）は WHATWG Encoding Standard を参照しています。

- **対象仕様・データ:**
  - WHATWG Encoding Standard (`https://encoding.spec.whatwg.org/`)
  - `index-jis0208.txt`
  - `index-jis0212.txt`
- **関連モジュール:**
  - `crates/dotrs-core/src/text/encoding/japanese.rs`
  - `crates/dotrs-core/src/text/encoding/tables/{mod.rs, jis_dec.rs, jis_enc_lo.rs, jis_enc_hi.rs}`
- **帰属表示・ライセンス:**
  - `Copyright © WHATWG (Apple, Google, Mozilla, Microsoft)`
  - 仕様文書は [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/)、仕様内のアルゴリズム実装および関連インデックスデータは [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/) として提供されています。

---

## 4. .NET Runtime API 仕様互換参照 (`dotnet/runtime`)

`dotrs` は名前空間構造（`System::*`）、`Decimal` の 96 bit 仮数＋スケール表現パーツ API、および `System::Text::RegularExpressions` の一部 API 仕様（`Regex::escape` / `Regex::unescape`・置換テンプレート書式）等において .NET の公開 API 仕様を参考に設計しています（実装自体は外部コードからの直接移植を行わない Pure Safe Rust の独自スクラッチ実装です）。

- **参照元プロジェクト:** `dotnet/runtime` (`https://github.com/dotnet/runtime`)
- **著作権表示・ライセンス (MIT License):**

```text
The MIT License (MIT)

Copyright (c) .NET Foundation and Contributors

All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE SOFTWARE.
```

---

## 5. Cryptographic Algorithms & Reference Specifications (dotrs-crypto)

`crates/dotrs-crypto` はすべて Pure Safe Rust（`#![no_std]`・`#![forbid(unsafe_code)]`・Panic-Free）で独自実装されており、**GPL / LGPL / AGPL / MPL 等のコピーレフト・制限付きライセンス系コードからの参照および移植は 0 件**です。準拠した公開標準仕様・学術アルゴリズムおよび設計参照した MIT 互換 OSS の帰属情報は以下のとおりです。

### 5-1. 準拠した公開標準仕様・学術アルゴリズム

- **公開標準仕様:**
  - **NIST FIPS 180-4:** Secure Hash Standard (`Sha1`, `Sha256`, `Sha384`, `Sha512`)
  - **NIST FIPS 197:** Advanced Encryption Standard (`AES-128`, `AES-192`, `AES-256`)
  - **NIST FIPS 202:** SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions (`Sha3_256`, `Sha3_384`, `Sha3_512`, `Shake128`, `Shake256`, `Keccak256` [原仕様サフィックス `0x01`])
  - **NIST SP 800-38A:** Recommendation for Block Cipher Modes of Operation (`AesCbc`: AES-128/192/256-CBC, PKCS#7 / NoPadding)
  - **NIST SP 800-38D:** Galois/Counter Mode (`Aes128Gcm`, `Aes256Gcm` / GHASH)
  - **NIST FIPS 186-5:** Digital Signature Standard (ECDSA / EdDSA)
  - **ISO/IEC 10118-3:** Dedicated Hash-Function 1 (`Ripemd160`)
  - **SEC 1 v2.0 / SEC 2 v2.0:** Elliptic Curve Cryptography (`secp256k1`, NIST P-256 `secp256r1`, SEC1 点表現・ECDH)
  - **ITU-T X.690:** ASN.1 確定長エンコーディング規則 (DER)
  - **IETF RFC 2104 / RFC 4231:** HMAC (`HmacSha1`, `HmacSha256`, `HmacSha384`, `HmacSha512`, `HmacSha3_256`, `HmacSha3_384`, `HmacSha3_512`)
  - **IETF RFC 5869:** HKDF (`HkdfSha256`, `HkdfSha384`, `HkdfSha512`)
  - **IETF RFC 7693:** The BLAKE2 Cryptographic Hash and Message Authentication Code (`Blake2b`)
  - **IETF RFC 8018:** PKCS #5 v2.1 PBKDF2 (`Pbkdf2`)
  - **IETF RFC 9106:** Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications (`Argon2id`, `Argon2Params`, `Argon2Quota`, PHC 文字列形式)
  - **IETF RFC 8439:** ChaCha20 and Poly1305 for IETF Protocols (`ChaCha20Poly1305`)
  - **IETF RFC 6979:** Deterministic Usage of DSA and ECDSA (HMAC-SHA256 DRBG)
  - **IETF RFC 7748:** Elliptic Curves for Security (`X25519`)
  - **IETF RFC 8032:** Edwards-Curve Digital Signature Algorithm (`Ed25519`)
  - **IETF RFC 5915 / RFC 5958 / RFC 5480 / RFC 8410 / RFC 7468:** SEC1 `ECPrivateKey`・PKCS#8 `OneAsymmetricKey`・EC / Curve25519 `SubjectPublicKeyInfo`・PEM テキスト形式
- **学術アルゴリズム:**
  - **Joan Boyar, René Peralta (2010 / 2012):** 定数時間ビットスライス AES S-Box 最小論理回路（秘密依存の S-Box テーブルルックアップ排除）
  - **Joost Renes, Craig Costello, Lejla Batina (2015 / EUROCRYPT 2016):** 素数位数短 Weierstrass 曲線（`secp256k1`, NIST P-256）の完全射影加法公式
  - **Huseyin Hisil, Kenneth Koon-Ho Wong, Gary Carter, Ed Dawson (ASIACRYPT 2008):** Twisted Edwards 拡張座標 $(X : Y : Z : T)$ 完全加算公式（`Ed25519`）

### 5-2. 設計参照した MIT 互換 OSS の著作権表示・ライセンス

#### (1) BearSSL (`https://bearssl.org/`)
定数時間ビットスライス AES の `aes_ct` 8×8 ビット直交変換表現および定数時間キャリーレス乗算構造の設計参照において参照しました。

- **著作権表示:** `Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>`
- **ライセンス (MIT License):**

```text
Permission is hereby granted, free of charge, to any person obtaining 
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be 
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, 
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND 
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

#### (2) RustCrypto (`https://github.com/RustCrypto`)
定数時間体・スカラー演算、AEAD・MAC/KDF・PEM/DER 境界検証の設計参照において、デュアルライセンス `Apache-2.0 OR MIT` のうち **MIT License** 側を適用して参照しました。

- **著作権表示:** `Copyright (c) 2016-2026 RustCrypto Developers`
- **ライセンス (MIT License):**

```text
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

#### (3) dalek-cryptography (`https://github.com/dalek-cryptography/curve25519-dalek`)
51-bit リム $\mathbb{F}_{2^{255}-19}$ 体演算・Twisted Edwards 拡張座標表現および Ed25519 カノニカル検証の設計参照において、`Apache-2.0 OR MIT`（v4 以降の MIT 側適用）および旧版の `BSD-3-Clause` 互換許諾に基づき参照しました。

- **著作権表示:**
  - `Copyright (c) 2016-2021 isis agora lovecruft, Henry de Valence`
  - `Copyright (c) 2022-2026 curve25519-dalek contributors`
- **ライセンス (MIT License / 旧版 BSD-3-Clause 互換許諾):**

```text
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

```text
BSD-3-Clause (curve25519-dalek prior versions):
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:
1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.
3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.
```

---

## 6. Networking, TLS, HTTP & WebSocket Reference Specifications (dotrs-net)

`crates/dotrs-net` を含む `dotrs` 全 11 クレート（`dotrs-math`, `dotrs-pal`, `dotrs-async`, `dotrs-core`, `dotrs-crypto`, `dotrs-toml`, `dotrs-yaml`, `dotrs-xml`, `dotrs-compression`, `dotrs-net`, `dotrs`）は、すべて外部クレート依存ゼロ・Pure Safe Rust（`dotrs-pal` 除く）の独自実装であり、**GPL / LGPL / AGPL / MPL 等のコピーレフト・制限付きライセンスに由来するコードおよびテーブルは 0 件**です。`dotrs-net` が準拠した公開標準仕様は以下のとおりです。

- **IETF RFC 3986 / RFC 8089:** Uniform Resource Identifier (URI): Generic Syntax & The `"file"` URI Scheme（`Uri`, `UriBuilder`, `QueryParams`, `file://` パス相互変換）
- **IETF RFC 4632 / RFC 4291:** Classless Inter-domain Routing (CIDR) & IP Version 6 Addressing Architecture（`IPNetwork`）
- **IETF RFC 7301:** Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension（`TlsClientConfig` / `TlsServerConfig` / `TlsStream` ALPN）
- **IETF RFC 7578:** Returning Values from Forms: `multipart/form-data`（`MultipartFormDataContent`）
- **IETF RFC 9110 / RFC 9112:** HTTP Semantics & HTTP/1.1（`HttpClient`, `HttpResponseStream`, `StreamContent`, `ContentDecoder`, `HttpProxy` HTTP `CONNECT` トンネリング, `HttpRetryPolicy` `Retry-After` 解析）
- **IETF RFC 6455:** The WebSocket Protocol（`WebSocketCodec`, `ClientWebSocket`, `ws://` / `wss://` Upgrade, フレームマスキング・断片化・Close/Ping/Pong）
- **WHATWG HTML Living Standard (Server-Sent Events):** `text/event-stream` ストリーミング解析（`SseEvent`, `SseOptions`, `SseParser`, `SseReader`）
  - **帰属表示・ライセンス:** `Copyright © WHATWG (Apple, Google, Mozilla, Microsoft)`。仕様文書は [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/)、仕様内のアルゴリズムは [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/) として提供されています。

---

## 7. Numerical & Mathematical Algorithms (dotrs-math)

`crates/dotrs-math` は外部クレート依存ゼロ・`libm` 非リンク・Pure Safe Rust（`#![no_std]`・`#![forbid(unsafe_code)]`・Panic-Free）の独自実装であり、**GPL / LGPL / AGPL / MPL 等のコピーレフト・制限付きライセンスに由来するコードおよびテーブルは 0 件**です。準拠した公開標準仕様および学術アルゴリズムは以下のとおりです。

- **IEEE 754-2019 (ISO/IEC 60559):** 2 進浮動小数点演算標準（単一丸め積和演算 `fma`、平方根、`ILogB`、`ScaleB`、`IEEERemainder`、`BitIncrement`/`BitDecrement`、`sinPi`/`cosPi`/`tanPi`、特殊値・負ゼロ符号規則）
- **公開学術アルゴリズム:**
  - **W. J. Cody, W. Waite (1980):** 多語分割定数による三角関数・指数関数の中小引数区間縮小
  - **M. H. Payne, R. N. Hanek (1983):** 多倍長 `2/π` ビットテーブルによる大引数（最大 `f64::MAX`）三角関数区間縮小（`2/π` テーブルは Machin の公式より独自算出）
  - **T. J. Dekker (1971) / D. E. Knuth (1969):** 誤差なし変換（`FastTwoSum` / `TwoSum`）および倍精度拡張演算（`HiLo`）
  - **A. Karatsuba, Y. Ofman (1962):** 分割統治による高速多倍長乗算（`BigInteger`）
  - **D. E. Knuth (1969, TAOCP Vol. 2):** Algorithm D 多倍長除算（`BigInteger::div_rem`）
  - **R. L. Smith (1962):** 耐オーバーフロー複素除算（`Complex`）
  - **T. E. Hull, T. F. Fairgrieve, P. T. P. Tang (1997):** 耐オーバーフロー・高精度複素逆三角関数（`Complex::asin` / `acos`）
- **公開 API 仕様互換参照:** `.NET` ランタイム（`dotnet/runtime`, MIT License — 上記 §4 参照）の `System.Math`, `System.MathF`, `System.Numerics.*` 公開仕様（実装は独自スクラッチ実装）。

---

## 8. TOML Format Specifications (dotrs-toml)

`crates/dotrs-toml` は外部クレート依存ゼロ・Pure Safe Rust（`#![no_std]`・`#![forbid(unsafe_code)]`・Panic-Free）の独自クリーンルーム実装であり、**GPL / LGPL / AGPL / MPL 等のコピーレフト系ライセンスに由来するコードおよびテーブルは 0 件**です。準拠した公開標準仕様は以下のとおりです。

- **TOML v1.0.0 Specification (`https://toml.io/en/v1.0.0`):** 既定モード（`TomlVersion::V1_0`）および正規シリアライザの準拠対象（キー構文、文字列 4 種、整数・浮動小数点、配列・インラインテーブル・テーブル配列、テーブル再定義規則）
- **TOML v1.1.0 Specification (`https://toml.io/en/v1.1.0`):** オプトインモード（`TomlVersion::V1_1`）における拡張（インラインテーブル内の改行・コメント・末尾カンマ許可、`\e`・`\xHH` エスケープ、日時・時刻の秒省略）
- **IETF RFC 3339:** *Date and Time on the Internet: Timestamps*（`TomlDateTime` の日時書式、実カレンダー・閏年検証、UTC オフセット、閏秒扱い）
- **公開 API 仕様互換参照:** `.NET` ランタイム（`dotnet/runtime`, MIT License — 上記 §4 参照）の名前空間規約（本リポジトリでは `System::Text::Toml` として公開）。

---

## 9. YAML Format Specifications (dotrs-yaml)

`crates/dotrs-yaml` は外部クレート依存ゼロ・Pure Safe Rust（`#![no_std]`・`#![forbid(unsafe_code)]`・Panic-Free）の独自クリーンルーム実装であり、**GPL / LGPL / AGPL / MPL 等のコピーレフト系ライセンスに由来するコードおよびテーブルは 0 件**です。準拠した公開標準仕様は以下のとおりです。

- **YAML Ain't Markup Language (YAML™) Version 1.2.2 (`https://yaml.org/spec/1.2.2/`):** Core / JSON / Failsafe スキーマ、5 種スカラー、Block / Flow コレクション、インデント規則、エスケープ、ディレクティブ、マルチドキュメントストリーム、アンカー/エイリアス、`c-printable` 文字集合
- **YAML 1.1 Merge Key Language-Independent Type (`https://yaml.org/type/merge.html`):** オプション制御可能なマージキー `<<` の継承解決仕様
- **IETF RFC 3339:** *Date and Time on the Internet: Timestamps*（`YamlDateTime` の日時書式、実カレンダー・閏年検証、UTC オフセット）
- **公開 API 仕様互換参照:** `.NET` ランタイム（`dotnet/runtime`, MIT License — 上記 §4 参照）の名前空間規約（本リポジトリでは `System::Text::Yaml` として公開）。

---

## 10. XML & XPath Specifications (dotrs-xml)

`crates/dotrs-xml` は外部クレート依存ゼロ・Pure Safe Rust（`#![no_std]`・`#![forbid(unsafe_code)]`・Panic-Free）の独自クリーンルーム実装であり、**GPL / LGPL / AGPL / MPL 等のコピーレフト系ライセンスに由来するコードおよびテーブルは 0 件**です。準拠した公開標準仕様は以下のとおりです。

- **W3C Extensible Markup Language (XML) 1.0 (Fifth Edition) (`https://www.w3.org/TR/xml/`):** `Char` / `NameStartChar` / `NameChar` 文字規則、整形式制約、§2.11 改行正規化、§3.3.3 属性値空白正規化、コメント・処理命令・CDATA・XML 宣言・文字参照・内部一般実体処理
- **W3C Namespaces in XML 1.0 (Third Edition) (`https://www.w3.org/TR/xml-names/`):** `NCName` / `QName` 検証、予約 `xml` / `xmlns` 規則、デフォルト名前空間の要素限定適用、展開属性名重複禁止
- **W3C XML Schema Definition Language (XSD) 1.1 Part 2: Datatypes (`https://www.w3.org/TR/xmlschema11-2/`):** `boolean` / 整数 / `float`・`double`（`"INF"`, `"-INF"`, `"NaN"`）・日時・`duration`（ISO 8601 `PnDTnHnMnS`）字句規則
- **W3C XML Path Language (XPath) Version 1.0 (`https://www.w3.org/TR/xpath-10/`):** 安全なサブセット探索記法（`/`, `//`, `./`, `*`, `prefix:local`, `@attr`, 位置述語 `[n]`, 属性/子要素一致述語）
- **公開 API 仕様互換参照:** `.NET` ランタイム（`dotnet/runtime`, MIT License — 上記 §4 参照）の `System.Xml` 公開仕様（`XmlReader` / `XmlWriter` / `XmlConvert` / `XDocument` / `XElement` / `XName` / `XNamespace` / `SaveOptions` 等）。

---

## 11. Compression & Archive Specifications (dotrs-compression)

`crates/dotrs-compression` および `crates/dotrs/src/http_compression.rs` は外部クレート依存ゼロ・Pure Safe Rust（`#![no_std]`・`#![forbid(unsafe_code)]`・Panic-Free）の独自クリーンルーム実装であり、**GPL / LGPL / AGPL / MPL 等のコピーレフト系ライセンスに由来するコードおよびテーブルは 0 件**です。準拠した公開標準仕様は以下のとおりです。

- **IETF RFC 1950:** *ZLIB Compressed Data Format Specification version 3.3*（ZLib ヘッダ検証、Adler-32 チェックサム、`FDICT` 事前辞書）
- **IETF RFC 1951:** *DEFLATE Compressed Data Format Specification version 1.3*（Stored / Fixed / Dynamic Huffman、15bit 深さ制限、LZ77 符号化・復号）
- **IETF RFC 1952:** *GZIP file format specification version 4.3*（`GZipHeader` フラグ群、CRC-32 / ISIZE 検証、複数メンバー連結）
- **IETF RFC 8878:** *Zstandard Compression and the `'application/zstd'` Media Type*（フレーム/ブロック構造、FSE・Huffman テーブル、Repeated Offsets 遷移規則、Formatted/Raw 辞書形式）
- **IETF RFC 9110:** *HTTP Semantics*（`Content-Encoding`：`gzip` / `deflate` / `zstd` デコード契約）
- **PKWARE `.ZIP` File Format Specification (`APPNOTE.TXT`):** Stored (Method 0) / Deflate (Method 8) / Zstandard (Method 93)、EOCD / EOCD64、ZIP64 Extended Information Extra Field (`0x0001`)、Extended Timestamp (`0x5455`)、NTFS Timestamp (`0x000A`)
- **Info-ZIP Application Note Extra Fields:** Info-ZIP Unicode Path Extra Field (`0x7075`) および Info-ZIP Unicode Comment Extra Field (`0x6375`)
- **IEEE Std 1003.1 (POSIX.1-2001) USTAR / PAX (`pax` Interchange Format) ＆ GNU tar 拡張読取仕様:** USTAR ヘッダ、PAX `'x'` / `'g'` 拡張属性、互換参照としての GNU tar `'L'` / `'K'` 長大パスおよび base-256 数値表現の読取仕様
- **Unicode Character Database (UCD) ＆ IBM Code Page 437:** 結合濁点 (`U+3099`)・結合半濁点 (`U+309A`) 合成規則（上記 §1 Unicode License v3 準拠の最小テーブル）および IBM Code Page 437 256 文字変換表
- **公開 API 仕様互換参照:** `.NET` ランタイム（`dotnet/runtime`, MIT License — 上記 §4 参照）の `System.IO.Compression` / `System.Formats.Tar` 公開 API 構造。

---

## 12. RSA Public-Key Cryptography Specifications (dotrs-rsa)

`crates/dotrs-rsa` は外部クレート依存ゼロ・Pure Safe Rust（`#![no_std]`・`#![forbid(unsafe_code)]`・Panic-Free）の独自クリーンルーム実装であり、**GPL / LGPL / AGPL / MPL 等のコピーレフト・制限付きライセンスに由来するコードおよびテーブルは 0 件**です。準拠した公開標準仕様および公開学術アルゴリズムは以下のとおりです。

- **IETF RFC 8017 (PKCS #1 v2.2):** *RSA Cryptography Specifications Version 2.2*（RSASSA-PKCS1-v1_5・RSASSA-PSS・RSAES-OAEP・RSAES-PKCS1-v1_5・MGF1・`DigestInfo` DER プレフィックス・`RSAPublicKey` / `RSAPrivateKey`）
- **IETF RFC 9688:** *Use of the SHA3 One-Way Hash Functions in the Cryptographic Message Syntax (CMS) / PKCS #1*（SHA3-256 / SHA3-384 / SHA3-512 `DigestInfo` parameters 省略規則）
- **NIST FIPS 186-5:** *Digital Signature Standard (DSS)*（2048 / 3072 / 4096-bit 鍵生成における素数下限・$|p - q| > 2^{\text{bits}/2 - 100}$・Miller-Rabin ラウンド基準）
- **ITU-T X.690 / IETF RFC 5208 / RFC 5280 / RFC 7468:** ASN.1 確定長 DER 最小整数エンコード・PKCS#8 `PrivateKeyInfo`・X.509 `SubjectPublicKeyInfo`・PEM 形式
- **公開学術アルゴリズム:** P. L. Montgomery (1985) *Modular Multiplication Without Trial Division*（CIOS 定数時間モンゴメリ乗算・4-bit 固定窓全エントリ走査・CRT＋CSPRNG RSA ブラインディング・再検証によるフォールト対策）
- **公開 API 仕様互換参照:** `.NET` ランタイム（`dotnet/runtime`, MIT License — 上記 §4 参照）の `System.Security.Cryptography.RSA` / `RSAParameters` / `RSAEncryptionPadding` / `RSASignaturePadding` 公開 API 構造。

---

## 13. Post-Quantum Cryptography Specifications (dotrs-pqc)

`crates/dotrs-pqc` は外部クレート依存ゼロ・Pure Safe Rust（`#![no_std]`・`#![forbid(unsafe_code)]`・Panic-Free）の独自クリーンルーム実装であり、**GPL / LGPL / AGPL / MPL 等のコピーレフト・制限付きライセンスに由来するコードおよびテーブルは 0 件**です。準拠した公開標準仕様は以下のとおりです。

- **NIST FIPS 203:** *Module-Lattice-Based Key-Encapsulation Mechanism Standard*（`MLKem`: `ML-KEM-512` / `768` / `1024`、§7.2/§7.3 検証、Algorithm 18 定数時間暗黙拒否 `implicit_rejection`）
- **NIST FIPS 204:** *Module-Lattice-Based Digital Signature Standard*（`MLDsa`: `ML-DSA-44` / `65` / `87`、Pure / Context / 決定論 / 外部 `mu` / `HashML-DSA`、§7.2 厳格ヒントデコード、`fiat_shamir_with_aborts`）
- **NIST FIPS 205:** *Stateless Hash-Based Digital Signature Standard*（`SlhDsa`: SHA2 系 6 種・SHAKE 系 6 種全 12 セット、§11.1 非圧縮 32B `ADRS`・§11.2 22B 圧縮 `ADRS^c`、`HashSLH-DSA`）
- **IETF LAMPS RFC 9881 / RFC 9935 / RFC 9909:** X.509 `SubjectPublicKeyInfo`（`parameters` ABSENT）および PKCS#8 `PrivateKeyInfo` / `OneAsymmetricKey` 鍵エンコード（`MLKem` / `MLDsa` の `seed` / `expandedKey` / `both` `CHOICE`、および `SlhDsa` の生 `4n` B `OCTET STRING` 格納）
- **公開 API 仕様互換参照:** `.NET` ランタイム（`dotnet/runtime`, MIT License — 上記 §4 参照）の `System.Security.Cryptography.{MLKem, MLKemAlgorithm, MLDsa, MLDsaAlgorithm, SlhDsa, SlhDsaAlgorithm}` 公開 API 構造。
