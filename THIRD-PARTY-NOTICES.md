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
