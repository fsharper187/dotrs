# dotrs

`dotrs` は、C# / .NET の開発体験を好む開発者が、**自分自身の開発用途のためにゼロから設計・構築した Rust 独自標準ライブラリ**（`#![no_std]` + `alloc` / 外部クレート依存ゼロ）です。

Windows（Win32 API 直結・追加ランタイム不要）および Linux（Debian `glibc` / Alpine `musl`）のクロスプラットフォーム環境に対応し、軽量な非同期ランタイム（`async` / `await`）から暗号基盤・ネットワーク通信までを単一の基盤として内蔵しています。

## 目的と設計原則

`.NET`（`.NET 11`）の直感的な名前空間・API 体系（`dotrs::System::*`）を参考にしつつ、歴史的な設計負債を持ち込まず Rust の所有権モデルに合わせて再設計しています。

* **外部クレート依存ゼロ（サプライチェーン攻撃対策）：** 外部クレートを一切使用せず、Rust 標準の `core` / `alloc` と OS ネイティブ API のみで完結させています。
* **高速ビルドとバイナリ小型化：** ライブラリ本体のフルビルド 5.0 秒以内を厳格な品質ゲートとして維持し、Cargo `features` によって不要な OS リンクや機能モジュールを完全に切り離せる構造としています。
* **安全性と Panic-Free 設計：** OS 抽象化層（`dotrs-pal`）以外の全クレートで `#![forbid(unsafe_code)]` を強制し、`panic = "abort"` 環境下でライブラリ内部のパニック要因（`unwrap` や境界未検査の添字アクセス等）を排除しています。
* **3 環境一括のネイティブ実機検証と `.NET 11` 適合検証：** Windows（Win32 API）、WSL Debian（`glibc`）、WSL Alpine（`musl`）の 3 環境すべてにおいて、ビルド時間計測・`#![no_std]` 実機統合テスト、および `.NET 11` 標準ライブラリとの入出力同一性検証を通過させています。

## ワークスペース構成（全 6 クレート）

* `crates/dotrs-pal`：OS 固有 API（Win32 API / Linux システムコール・`libc`・ファイル監視・シグナル・ソケット・OS ネイティブ TLS）を隔離する唯一の `unsafe` 許可層
* `crates/dotrs-async`：`#![forbid(unsafe_code)]` で実装された軽量 `async` / `await` 実行基盤・ワーカースレッドプール・タスク合成・タイマー・同期制御（`AsyncSemaphore` / `Channels`）・キャンセル制御
* `crates/dotrs-core`：`System` 基本型（`Decimal`、UTC/JST 日時、`Guid` v4/v7、`Convert`、コレクション）、高度入出力（`BufReader` / `BufWriter`、再帰走査、アトミック保存、ファイルロック、ファイルシステム監視）、コンソール・プロセス・シグナル制御、ロギング、データ形式（JSON / JSON Lines / CSV / INI）、日本語・ホスト系（EBCDIC）対応 `Encoding`、線形時間 `Regex` 等
* `crates/dotrs-crypto`：`#![forbid(unsafe_code)]`・定数時間実装による暗号基盤（SHA-2 / SHA-1 / RIPEMD-160、HMAC / HKDF / PBKDF2、ChaCha20-Poly1305、ビットスライス AES-128/256-GCM、Secp256k1 / P-256 / Ed25519 / X25519、PEM / DER 鍵入出力、メモリゼロ化）
* `crates/dotrs-net`：URI / CIDR、DNS、TCP / UDP、OS ネイティブ TLS（サーバー TLS・相互 TLS・カスタム CA・ALPN 対応）、HTTP/1.1 クライアント（ストリーミング・プロキシ・マルチパート対応）、Server-Sent Events（SSE）、WebSocket（RFC 6455）等のネットワーク基盤
* `crates/dotrs`：`dotrs::System::*` 統合名前空間（全 21 名前空間）、`prelude`、`entry!` マクロおよび機能別 Cargo `features` を提供するファサードクレート

## 開発体制（AI 駆動開発について）

本プロジェクトは、オーナー自身によるアーキテクチャ方針・機能取捨選択・厳格な設計規約および実機テストゲートの統制のもと、すべて以下の AI ツールを用いて構築しています。

* **要件整理・仕様策定・詳細チャンク設計：** Gemini チャット (Carbon High)
* **ソースコード生成・テスト実装・ドキュメント同期：** Antigravity (Orchestrator: Gemini 4 Carbon High) および Gemini チャット (Carbon High)

## ビルド計測・テスト実行

```cmd
cargo setup-wsl
cargo test-all
```

* `cargo setup-wsl`：WSL 上の Linux 検証環境（Debian `glibc` / Alpine `musl`）を診断・自動構築します（初回のみ）。
* `cargo test-all`：Windows / Debian / Alpine の全 3 環境でライブラリビルド時間の計測と実機テストスイートを一括実行します。

## ドキュメント・適合検証

全 21 名前空間の `.NET 11` 対応 API リファレンス・設計相違点・コード例、および `.NET 11` との入出力適合テストスイートは以下のリポジトリで公開しています。

* 日本語ドキュメント・API リファレンス・コード例辞典：[dotrs-doc](https://github.com/fsharper187/dotrs-doc)
* `.NET 11` 入出力同一性検証スイート（Windows / `glibc` / `musl` 全 2,744 件適合検証済み）：[dotrs-conformance](https://github.com/fsharper187/dotrs-conformance)

## ライセンスと派生プロジェクトの方針

* **`dotrs` 本体：** 本リポジトリのソースコードは [MIT License](./LICENSE) の下で公開しています。公開標準仕様や MIT 互換 OSS の設計・マッピングデータを参照した箇所の帰属表示については [THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md) を参照してください。
* **派生プロジェクト群：** `dotrs` を基盤として別リポジトリで開発・展開する拡張ライブラリ、上位フレームワーク、アプリケーション群（圧縮・アーカイブ、サーバー・バッチ基盤、データベース接続、GUI・音声基盤、高速テキストエディタ等
