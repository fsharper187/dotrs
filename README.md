# dotrs

`dotrs` は、C# / .NET の開発体験を好む開発者が、**自分自身の開発用途のためにゼロから設計・構築した Rust 独自標準ライブラリ**（`#![no_std]` + `alloc` / 外部クレート依存ゼロ）です。

Windows（Win32 API 直結・追加ランタイム不要）、Linux（Debian `glibc` / Alpine `musl`）、UEFI（`x86_64-unknown-uefi`）、および純ベアメタル（`x86_64-unknown-none`・`+soft-float` 維持）の全 5 ターゲットに対応し、軽量な非同期ランタイム（`async` / `await`）から暗号基盤・耐量子暗号・ネットワーク通信までを単一の基盤として内蔵しています。

## 目的と設計原則

`.NET`（`.NET 11`）の直感的な名前空間・API 体系（`dotrs::System::*`）を参考にしつつ、歴史的な設計負債を持ち込まず Rust の所有権モデルに合わせて再設計しています。

* **外部クレート依存ゼロ（サプライチェーン攻撃対策）：** 外部クレートを一切使用せず、Rust 標準の `core` / `alloc` と OS / ファームウェアネイティブ API のみで完結させています。
* **高速ビルドとバイナリ小型化：** ホスト 3 環境でライブラリ本体のフルビルド 5.0 秒以内を厳格な品質ゲートとして維持し、Cargo `features` によって不要な OS リンクや機能モジュールを完全に切り離せる構造としています。
* **安全性と Panic-Free 設計：** プラットフォーム抽象化層（`dotrs-pal`）以外の全クレートで `#![forbid(unsafe_code)]` を強制し、`panic = "abort"` 環境下でライブラリ内部のパニック要因（`unwrap` や境界未検査の添字アクセス等）を排除しています。
* **全 5 ターゲット一括の自動検証と `.NET 11` 適合検証：** Windows（Win32 API）、WSL Debian（`glibc`）、WSL Alpine（`musl`）、UEFI（QEMU + OVMF ヘッドレス E2E）、純ベアメタル（フリースタンディング ELF リンク＆`+soft-float` 逆アセンブル監査）の全 5 フェーズにおいて、ビルド時間計測・実機テスト・機械監査を通過させています。

## ワークスペース構成（全 13 クレート・v1.4）

すべての内部クレートのバージョンを `1.4.0` に統一しています。

* `crates/dotrs-math`：内部依存ゼロの最下層独立クレート（`#![no_std]`・`#![forbid(unsafe_code)]`・`libm` 非リンク）。IEEE 754 操作・厳密ソフトウェア FMA・Payne-Hanek 区間縮小を備えた `System::{Math, MathF}` 完全版、および `numerics` Feature 時の `System::Numerics` 全 10 型（`BitOperations`, `Vector2/3/4`, `Matrix3x2`, `Matrix4x4`, `Quaternion`, `Plane`, `Complex`, `BigInteger`）
* `crates/dotrs-pal`：OS / ファームウェア固有 API（Win32 API / Linux システムコール・`libc`・UEFI Boot/Runtime Services・純ベアメタル VTable・フリーリストアロケータ・ファイル監視・シグナル・ソケット・OS ネイティブ TLS）を隔離する唯一の `unsafe` 許可層
* `crates/dotrs-async`：`#![forbid(unsafe_code)]` で実装された軽量 `async` / `await` 実行基盤・ワーカースレッドプール（UEFI / ベアメタル環境ではカレントスレッド単一ポーリングへ自動縮退）・タスク合成・タイマー・同期制御（`AsyncSemaphore` / `Channels`）・キャンセル制御
* `crates/dotrs-core`：`System` 基本型（`Decimal`、UTC/JST 日時、`Guid` v4/v7、`Convert`、コレクション、`dotrs-math` 再公開）、高度入出力（`BufReader` / `BufWriter`、再帰走査、アトミック保存、ファイルロック、ファイルシステム監視）、コンソール・プロセス・シグナル制御、ロギング、データ形式（JSON / JSON Lines / CSV / INI）、日本語・ホスト系（EBCDIC）対応 `Encoding`、線形時間 `Regex` 等
* `crates/dotrs-crypto`：`#![forbid(unsafe_code)]`・定数時間実装による暗号基盤（SHA-2 / SHA-1 / RIPEMD-160、SHA-3 / SHAKE / HMAC-SHA3 / Keccak256、BLAKE2b、HMAC / HKDF / PBKDF2、Argon2id［PHC 文字列形式・`Argon2Quota` 付き］、ChaCha20-Poly1305、ビットスライス AES-128/256-GCM、定数時間ビットスライス AES-128/192/256-CBC、Secp256k1 / P-256 / Ed25519 / X25519、PEM / DER 鍵入出力、メモリゼロ化）
* `crates/dotrs-pqc`：`#![forbid(unsafe_code)]`・`dotrs-crypto` のみに依存する Pure Safe Rust 実装の耐量子暗号（PQC）基盤。NIST FIPS 203 `MLKem`（512 / 768 / 1024・§7.2/§7.3 検証・定数時間暗黙拒否）、NIST FIPS 204 `MLDsa`（44 / 65 / 87・Pure / Context / 決定論 / 外部 `mu` / `HashML-DSA`・厳格 `sigDecode`）、NIST FIPS 205 `SlhDsa`（SHA2 / SHAKE 全 12 セット・§11.1/§11.2 切替・`HashSLH-DSA`）、IETF LAMPS / `.NET 11` 互換 PKCS#8・SPKI DER/PEM 入出力（`pqc` Feature）
* `crates/dotrs-rsa`：`#![forbid(unsafe_code)]`・`dotrs-crypto` のみに依存する Pure Safe Rust 実装の RSA 暗号・電子署名基盤（2048 / 3072 / 4096-bit 素数篩＋モンゴメリ Miller-Rabin 鍵生成、定数時間モンゴメリ冪乗余、CRT＋CSPRNG ブラインディング＋Bellcore 故障攻撃再検算、RSASSA-PKCS1-v1_5 / RSASSA-PSS、RSA-OAEP / PKCS#1 v1.5 暗号化、PKCS#1 / SPKI / PKCS#8 DER・PEM 鍵入出力、`rsa` Feature）
* `crates/dotrs-toml`：`#![forbid(unsafe_code)]`・`dotrs-core` のみに依存する TOML v1.0 / v1.1（オプトイン）パーサ・正規シリアライザ・無損失ドキュメント編集基盤（`System::Text::Toml`、`toml` Feature）
* `crates/dotrs-yaml`：`#![forbid(unsafe_code)]`・`dotrs-core` のみに依存する YAML 1.2.2 パーサ・シリアライザ・アンカー/マージ解決・無損失ドキュメント編集基盤（`System::Text::Yaml`、`yaml` Feature）
* `crates/dotrs-xml`：`#![forbid(unsafe_code)]`・`dotrs-core` のみに依存する W3C XML 1.0 第 5 版 / Namespaces in XML 1.0 準拠・無損失ラウンドトリップ・XPath サブセット基盤（単一統合 `System::Xml`、`xml` Feature）
* `crates/dotrs-compression`：`#![forbid(unsafe_code)]`・`dotrs-core` のみに依存する圧縮・アーカイブ基盤。Deflate / ZLib / GZip / Zstandard（辞書学習含む）/ ZIP（ZIP64・日本語復元）を `System::IO::Compression` へ、USTAR / PAX / GNU TAR を `System::Formats::Tar` へ公開（`compression` Feature）
* `crates/dotrs-net`：URI / CIDR、DNS、TCP / UDP、OS ネイティブ TLS（サーバー TLS・相互 TLS・カスタム CA・ALPN 対応）、HTTP/1.1 クライアント（ストリーミング・プロキシ・マルチパート対応）、Server-Sent Events（SSE）、WebSocket（RFC 6455）等のネットワーク基盤
* `crates/dotrs`：`dotrs::System::*` 統合名前空間、`prelude`、`dotrs::runtime`（UEFI / ベアメタル初期化・遷移・FS/Net ドライバ登録 API を常時公開）、`entry!` マクロおよび機能別 Cargo `features` を提供するファサードクレート（`net` と `compression` が両方有効な場合は HTTP `ContentDecoder` 実装も `System::IO::Compression` に合流公開します）

## サポートターゲット（全 5 ターゲット・v1.4）

| Phase | ターゲット | 検証環境 | 備考 |
| :--- | :--- | :--- | :--- |
| **Phase A** | `x86_64-pc-windows-msvc` | Windows ホスト | Phase 1 ビルド 5.0 秒以内・非リンク監査 0 件 |
| **Phase B** | `x86_64-unknown-linux-gnu` | WSL `dotrs-debian` | Phase 1 ビルド 5.0 秒以内・非リンク監査 0 件 |
| **Phase C** | `x86_64-unknown-linux-musl` | WSL `dotrs-alpine` | Phase 1 ビルド 5.0 秒以内・非リンク監査 0 件 |
| **Phase D** | `x86_64-unknown-uefi` | Windows ホスト（QEMU + OVMF） | 3 プロファイルビルド・DLL import 0 件・FAT16 ESP E2E 実機テスト |
| **Phase E** | `x86_64-unknown-none` | Windows ホスト（クロスリンク監査） | 3 プロファイルビルド・ELF `NEEDED` 0 件・`+soft-float`（`xmm`/`ymm`/`zmm` 0 件） |

## Cargo Features（`default` と `offline`）

* **`default`：** `standalone-runtime`・`fs`・`fs-watch`・`process`・`json`・`encoding`・`regex`・`crypto`・`pqc`・`rsa`・`numerics`・`toml`・`yaml`・`xml`・`compression`・`net`・`tls`・`ws` をすべて有効化します。
* **`offline`（非通信一括メタ Feature）：** `net`・`tls`・`ws` を一切含めず、`standalone-runtime`・`fs`・`fs-watch`・`process`・`json`・`encoding`・`regex`・`crypto`・`pqc`・`rsa`・`numerics`・`toml`・`yaml`・`xml`・`compression` を一括有効化します。`dotrs-crypto`・`dotrs-pqc`・`dotrs-rsa` は OS CSPRNG（`bcrypt.dll` / `getrandom`）または UEFI/CPU 乱数のみを使用する Pure Safe Rust 実装のため、`offline` 構成では Windows / Debian `glibc` / Alpine `musl` の全 3 環境で `ws2_32.dll` / `secur32.dll` / `crypt32.dll` / `ncrypt.dll` / `libssl` / `libcrypto` のリンクが 0 件に保たれます（`cargo test-all` の Native Link Audit で毎回自動検証）。
* **個別 Feature：** `pqc`・`rsa`・`toml`・`yaml`・`xml`・`compression` を `--no-default-features` と組み合わせて個別に有効化できます。`dotrs::runtime` の UEFI / ベアメタル API（新規 12 シンボル）は `standalone-runtime` の有無を問わず全 5 ターゲットで常時公開されます。`dotrs::prelude` には名前衝突と解析コスト増大を防ぐため追加クレートの個別型および新規ベアメタル API は含めていません。

## 開発体制（AI 駆動開発について）

本プロジェクトは、オーナー自身によるアーキテクチャ方針・機能取捨選択・厳格な設計規約および実機テストゲートの統制のもと、すべて以下の AI ツールを用いて構築しています。

* **要件整理・仕様策定・詳細チャンク設計：** Gemini チャット (Carbon High)
* **ソースコード生成・テスト実装・ドキュメント同期：** Antigravity (Orchestrator: Gemini 4 Carbon High) および Gemini チャット (Carbon High)

## ビルド計測・テスト実行

```cmd
cargo setup-wsl
cargo setup-qemu
cargo test-all
```

* `cargo setup-wsl`：WSL 上の Linux 検証環境（Debian `glibc` / Alpine `musl`）を診断・自動構築します（初回のみ）。
* `cargo setup-qemu`：Windows ホスト上の UEFI / ベアメタル検証環境（`x86_64-unknown-uefi` / `x86_64-unknown-none`・`llvm-tools`・QEMU + OVMF）を冪等に診断・自動構築します（初回のみ）。
* `cargo test-uefi`：Phase D（UEFI 3 プロファイルビルド・DLL import 0 件監査・QEMU + OVMF ヘッドレス E2E）を単独実行します。
* `cargo test-none`：Phase E（純ベアメタル 3 プロファイルビルド・フリースタンディング ELF リンク・`NEEDED` 0 件・`+soft-float` 監査）を単独実行します。
* `cargo test-all`：Phase A（Windows）→ Phase B（Debian）→ Phase C（Alpine）→ Phase D（UEFI + QEMU）→ Phase E（`none` + `+soft-float`）の全 5 フェーズを一括実行・計測・機械監査します。

## ドキュメント・適合検証

全 27 名前空間・671 公開シンボルの `.NET 11` 対応 API リファレンス・設計相違点・コード例、および `.NET 11` との入出力適合テストスイートは以下のリポジトリで公開しています。

* 日本語ドキュメント・API リファレンス・コード例辞典：[dotrs-doc](https://github.com/fsharper187/dotrs-doc)
* `.NET 11` 入出力同一性検証スイート（Windows / `glibc` / `musl` 適合検証済み）：[dotrs-conformance](https://github.com/fsharper187/dotrs-conformance)

## ライセンスと派生プロジェクトの方針

* **`dotrs` 本体：** 本リポジトリのソースコードは [MIT License](./LICENSE) の下で公開しています。公開標準仕様や MIT 互換 OSS の設計・マッピングデータを参照した箇所の帰属表示については [THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md) を参照してください。
* **派生プロジェクト群：** `dotrs` を基盤として別リポジトリで開発・展開する拡張ライブラリ、上位フレームワーク、アプリケーション群（圧縮・アーカイブ、サーバー・バッチ基盤、データベース接続、GUI・音声基盤、高速テキストエディタ等）については、用途に応じて独自ライセンスまたは商用デュアルライセンス（有償ライセンス契約を含む）で提供する場合があります。

## コントリビューション・権利帰属に関する方針

本プロジェクトは開発者自身の用途のために構築しているライブラリであり、サプライチェーン安全性の維持および著作権の単一性（オーナー単独での完全な権利保持、ならびに将来の商用ライセンス提供・リポジトリ権限を含む権利譲渡等の契約柔軟性）を確保するため、**外部からの Pull Request は受け付けておりません**。

## 免責事項・商標について

* 本プロジェクトは個人の独立した研究開発プロジェクトであり、Microsoft Corporation とは一切関係ありません（提携、承認、後援、支援等を受けたものではありません）。記載されている `.NET`、`C#`、`Windows` 等の名称は、米国 Microsoft Corporation の米国およびその他の国における登録商標または商標です。
* 本プロジェクトは Google LLC とも提携・承認等の関係にはありません。記載されている `Gemini` および関連ツール名称は Google LLC の商標です。
