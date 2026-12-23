<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fission-systems/Fission/main/docs/assets/branding/fission-logo-dark.svg" />
  <img src="https://raw.githubusercontent.com/fission-systems/Fission/main/docs/assets/branding/fission-logo.svg" alt="Fission" width="760" />
</picture>

**エージェントとスクリプトのために作られたバイナリ解析ツールキット。**

ELF・PE・Mach-O · 逆アセンブル、逆コンパイル、エミュレーション、ファジング、検証 · バージョン管理された JSON 契約と MCP サーバー

[![CI](https://github.com/fission-systems/Fission/actions/workflows/ci.yml/badge.svg)](https://github.com/fission-systems/Fission/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fission-systems/Fission?sort=semver)](https://github.com/fission-systems/Fission/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/fission-systems/Fission/total?color=7059F6)](https://github.com/fission-systems/Fission/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Linux_%7C_macOS_%7C_Windows_%7C_Android-informational)](https://github.com/fission-systems/Fission/releases/latest)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/fission-systems/Fission/badge)](https://scorecard.dev/viewer/?uri=github.com/fission-systems/Fission)
[![ブラウザで試す](https://img.shields.io/badge/try_it-in_your_browser-7059F6)](https://studio.fission-systems.dev)
[![Discussions](https://img.shields.io/github/discussions/fission-systems/Fission?color=7059F6)](https://github.com/fission-systems/Fission/discussions)
[![Discord](https://img.shields.io/badge/Discord-join-5865F2?logo=discord&logoColor=white)](https://discord.gg/grDMvFfDRx)
[![Patreon](https://img.shields.io/badge/Patreon-support-F96854?logo=patreon&logoColor=white)](https://www.patreon.com/c/Fissionsystem)

[**Web サイト**](https://fission-systems.dev) · [**ドキュメント**](https://docs.fission-systems.dev) · [**Studio**](https://studio.fission-systems.dev) · [**ブログ**](https://fission-systems.dev/blog/) · [**FreshBench**](https://bench.fission-systems.dev) · [**Discussions**](https://github.com/fission-systems/Fission/discussions) · [**Discord**](https://discord.gg/grDMvFfDRx) · [**Patreon**](https://www.patreon.com/c/Fissionsystem)

[English](README.md) · [한국어](README.ko.md) · **日本語** · [简体中文](README.zh-CN.md)

</div>

> この文書は [README.md](README.md) の翻訳です。内容が食い違う場合は英語版が正となります。

---

Fission は ELF・PE・Mach-O バイナリを解析します。機械語は Ghidra の
Sleigh プロセッサ仕様で lift し、それ以降はすべて Fission 自身の Rust コードが
担います。逆アセンブル、相互参照とコールグラフ、関数の識別と型復元、C への
逆コンパイラ、関数ひとつやプログラム全体をサンドボックスで動かすエミュレータ、
カバレッジ誘導型ファジング、そして逆コンパイルした C を機械語と照らし合わせて
検査する `verify` がそこに含まれます。主なインターフェースは
`fission_cli` コマンドラインで、エージェントやスクリプト向けにバージョン管理
された JSON 契約を備えています。ネイティブのデスクトップ GUI は意図的に持ちません。
[Fission Studio](https://studio.fission-systems.dev) は同じエンジンを WebAssembly に
コンパイルし、ブラウザで動かします。

<p align="center">
  <img src="docs/assets/demo/fission-demo.gif" alt="小さな x86-64 Linux サンプルに対する fission_cli の実行: 関数一覧、ソースと並べた switch の逆コンパイル、同じ呼び出しの JSON 契約出力、エミュレータで結果を検査する verify" width="900" />
</p>

映像中のコマンドと出力はすべて、現在の CLI を実際に実行してスクリプトで取り込んだ
もので、Remotion でアニメーションを付けただけです。打ち直しや編集はしていません。
サンプル、取り込みスクリプト、映像のソースは [`docs/assets/demo/`](docs/assets/demo/)
にあります([MP4](docs/assets/demo/fission-demo.mp4) 版もあります)。

## 特長

- **エージェントのために作られています。** `--contract v1 --json` は JSON
  エンベロープ 1 つと型付きの終了コードを返します。`fission_cli schema` はその
  JSON Schema を、`fission_cli skill` はバイナリに組み込まれた使い方ガイドを出力し、
  `fission_cli mcp` は Claude Code、Codex などのための
  [MCP サーバー](#claude-codecodex-などの-mcp-クライアント)です。
- **実行して検査します。** `fission_cli verify` は逆コンパイルした関数を解釈実行し、
  元の機械語を Fission 自身のエミュレータで同じ入力で実行して、戻り値・呼び出し・
  ストアを比較します。結果は Equivalent か Diverged で、検査した実行回数も報告します
  ([仕組み](https://fission-systems.dev/blog/checking-a-decompiler-by-running-it.html))。
- **独自の Rust パイプライン。** Sleigh プロセッサ仕様はデータとして読み、lift 以降は
  すべて Fission 自身のコードです。Ghidra は実行しません。
- **解析の流れ全体。** 逆アセンブル、相互参照、コールグラフ、パッチ、
  スクリプト、エミュレータのサンドボックス、ファザー、デバッガ、そして元に戻す・やり直しに
  対応した解析プロジェクト(名前、シグネチャ、メモ)。
- **どこでも動きます。** Linux、macOS、Windows、Android(Termux)、そして
  ブラウザ。Homebrew、deb/rpm、Nix、Cargo、インストールスクリプトで導入できます。
- **計測は公開で。** 出力品質は、どの逆コンパイラのチューニングにも使われていない
  C プロジェクトのコーパス [FreshBench](https://bench.fission-systems.dev) で採点し、
  正しさは実行によって別に計測します。

## インストールせずに試す

[Fission Studio](https://studio.fission-systems.dev) はブラウザで動く同じエンジン
です。小さな ELF や PE ファイルをドロップするか、同梱のサンプルを開くと、関数一覧、
逆コンパイルされた C、`verify` の判定が見られます。ファイルはタブの中にとどまり、
何もアップロードされません。ファイルを実行するのは Fission 自身のエミュレータだけです。

> **信頼できないバイナリの扱い。** Fission は入力ファイルをデータとして扱います。
> `call`、`sandbox`、`fuzz`、`verify` はゲストコードをホスト上で直接実行せず、
> Fission 自身のエミュレータ内で命令予算付きで実行し、`patch` は元のファイルを
> 上書きせず新しいファイルを書き出します。サンプルの取り扱いルールは
> [`docs/MALWARE_SAMPLE_POLICY.md`](docs/MALWARE_SAMPLE_POLICY.md)、脆弱性は
> [`SECURITY.md`](SECURITY.md) に従って非公開で報告してください。

## インストール

すべてのインストール方法とプラットフォーム別の選択ツールは
<https://fission-systems.dev/install/> にあります。

- **Homebrew**(macOS、Linux): `brew install fission-systems/tap/fission-cli`
- **インストールスクリプト**(macOS、Linux、Android/Termux): `curl -fsSL https://raw.githubusercontent.com/fission-systems/Fission/main/install.sh | sh`。`~/.local` にインストールしダウンロードの SHA-256 を検証します。`FISSION_PREFIX` でインストール先を、`FISSION_VERSION` でリリースタグを指定できます。
- **リリースアーカイブ**(下記 6 ターゲット): 任意の場所に展開し `bin/fission_cli` を実行します。
- **Linux パッケージ**(x86-64、arm64): [最新リリース](https://github.com/fission-systems/Fission/releases/latest)の `.deb` と `.rpm`。下記を参照してください。
- **Cargo**(ソース): `cargo install --locked --git https://github.com/fission-systems/Fission --tag "$TAG" fission-cli`。
- **Nix**(flakes、ソース): `nix run github:fission-systems/Fission -- --version` または `nix profile install github:fission-systems/Fission`。

[リリースページ](https://github.com/fission-systems/Fission/releases/latest)の**リリースターゲット**:

| ターゲット | アーカイブ / パッケージ |
|---|---|
| Linux x86-64 | `.tar.gz`、`fission-cli_amd64.deb`、`fission-cli.x86_64.rpm` |
| Linux arm64 | `.tar.gz`、`fission-cli_arm64.deb`、`fission-cli.aarch64.rpm` |
| Android arm64(Termux) | `.tar.gz` またはインストールスクリプト |
| macOS Apple silicon | `.tar.gz`、Homebrew またはインストールスクリプト |
| macOS Intel | `.tar.gz`、Homebrew またはインストールスクリプト |
| Windows x64 | `.zip` |

v0.8.0 からバイナリがリソースを内蔵しています。v0.8.0 より前のリリースについては
[docs/DISTRIBUTION.md](docs/DISTRIBUTION.md#releases-before-v080)を参照してください。
`fission_cli resources status` で、リソースをどこで見つけたかを確認できます。

**Linux パッケージ**:v0.5.0 より後のリリースには x86-64・arm64 用の `.deb` と
`.rpm` が添付され、`/usr` 以下にインストールされます(glibc 2.35 以上:Debian 12、
Ubuntu 22.04、Fedora 36、openSUSE Tumbleweed 以降)。arm64 では
`fission-cli_arm64.deb` または `fission-cli.aarch64.rpm` を使ってください。

```bash
curl -fsSLO https://github.com/fission-systems/Fission/releases/latest/download/fission-cli_amd64.deb
sudo apt install ./fission-cli_amd64.deb
# または
sudo dnf install https://github.com/fission-systems/Fission/releases/latest/download/fission-cli.x86_64.rpm
```

**ダウンロードの検証。** すべてのリリースは各アセットの SHA-256 を `SHA256SUMS`
に記載し、リリースワークフローがビルド来歴(コミットとワークフロー実行)に署名した
証明を添付します。手動で取得したアーカイブやパッケージはインストール前に両方を
確認してください:

```bash
sha256sum --ignore-missing -c SHA256SUMS      # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
gh attestation verify fission-x86_64-unknown-linux-gnu.tar.gz --repo fission-systems/Fission
```

その他の配布チャネルと状況:[docs/DISTRIBUTION.md](docs/DISTRIBUTION.md)。

**Cargo** はソースからビルドし、`TAG` でリリースを選びます:

```bash
TAG=$(curl -fsSL https://api.github.com/repos/fission-systems/Fission/releases/latest \
  | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
cargo install --locked --git https://github.com/fission-systems/Fission --tag "$TAG" fission-cli
```

**cargo binstall** はコンパイルせずにリリースアーカイブをダウンロードします:

```bash
cargo binstall fission-cli --git https://github.com/fission-systems/Fission --bin fission_cli
```

## クイックスタート

```c
// hello.c
#include <stdio.h>
#include <stdlib.h>

int sum_to(int n)
{
    int s = 0;
    for (int i = 0; i <= n; i++)
        s += i;
    return s;
}

int main(int argc, char **argv)
{
    printf("%d\n", sum_to(argc > 1 ? atoi(argv[1]) : 10));
    return 0;
}
```

x86-64 Linux 向けに `-O1` でコンパイルしたもの(`zig cc -target x86_64-linux-gnu -O1 -fno-inline -o hello hello.c`。
zig 0.15.2。どのコンパイラでも動き、アドレスは環境によって変わります):

```text
$ fission_cli info hello
Binary information
  Path:        hello
  Format:      ELF64
  Arch:        x86 64-bit (default)
  Language:    x86:LE:64:default  /  gcc
  Entry:       0x10014b0
  Image Base:  0x1000000
  Sections:    32
  Functions:   5
  IAT:         3
  Imports:     5
  Exports:     5

$ fission_cli list hello
Functions (5):
           Address      Size  Name
────────────────────────────────────────────────────────────
  0x0000010014b0      43  _start [export]
  0x0000010014e0      28  sum_to [export]
  0x000001001500      52  main [export]
  0x000001001540     102  __libc_csu_init [export]
  0x0000010015b0       6  __libc_csu_fini [export]

$ fission_cli decomp hello --name sum_to --no-header
int sum_to(int n)
{
    if (n >= 0) {
        return (uint)((int)(n - 1) * (unsigned long long)(uint)n >> 1) + n;
    } else {
        return 0;
    }
}
```

コンパイラはループを閉じた式に置き換えており、出力はソースではなくバイナリが実際に
行うことを示します。`decomp hello --all` で全関数を、`disasm` で命令を表示します。

`verify` は逆コンパイルされた C と元の機械語を Fission のエミュレータで同じ入力に
対して実行し、結果を比較します:

```text
$ fission_cli verify hello --addr 0x10014e0 --tier ground-truth
ground_truth: Equivalent { checked: 256 } (256/256 checked)
```

相互参照、コールグラフ、パッチ、スクリプト、エミュレータのサンドボックス、
デバッグ、そして逆コンパイル結果をエミュレートした機械語と照合する `verify` まで、
すべてのコマンドは [`docs/CLI.md`](docs/CLI.md) にあります。

## エージェント・スクリプト向け

`--contract v1` と `--json` を付けると、stdout に JSON エンベロープを 1 つと、
型付きの終了コード(0 ok、1 failed、2 usage、3 input、4 partial、5 timeout、
6 environment、70 internal)を返します:

```bash
fission_cli --contract v1 decomp hello --name sum_to --json
```

コマンドの完全な応答は 1 つのエンベロープです。`jq` で安定したフィールドだけを
抜き出すと次のようになります:

```bash
$ fission_cli --contract v1 info hello --json | jq '{contract, command, ok, data}'
{
  "contract": "fission-cli/1",
  "command": "info",
  "ok": true,
  "data": {
    "arch": "x86_64",
    "bits": 64,
    "entry": "0x10014b0",
    "exports": 5,
    "format": "ELF64",
    "functions": 5,
    "image_base": "0x1000000",
    "imports": 5,
    "path": "hello",
    "sections": 32
  }
}
```

`fission_cli schema` はエンベロープの JSON Schema を、`fission_cli schema
--error-codes` は安定したエラーコード一覧を、`fission_cli skill` はバイナリに
組み込まれた利用ガイドを出力します。契約の仕様は
[`docs/CLI.md`](docs/CLI.md#machine-contract---contract-v1)、スキーマは
[`docs/schemas/`](docs/schemas/) にあります。

### Claude Code、Codex などの MCP クライアント

<p align="center">
  <img src="docs/assets/demo/fission-agent-demo.gif" alt="Claude Code が fission_cli mcp で小さな x86-64 Linux の crackme を解く様子: 関数一覧、check_key の逆コンパイル、python3 でチェックを逆算してキーを求め、バイナリを実行して Access granted を表示" width="900" />
</p>

上の動画では、実際の Claude Code セッションがバイナリとこの MCP サーバーだけを
受け取ります。キーのチェックを逆コンパイルし、それを逆算して、見つけたキーで
プログラムを実行します。再生されるプロンプト、ツール呼び出し、結果はすべて
キャプチャしたテキストのままです。crackme のソース、セッション、キャプチャ
スクリプトは [`docs/assets/demo/`](docs/assets/demo/) にあります
([MP4](docs/assets/demo/fission-agent-demo.mp4) 版もあります)。

`fission_cli` が PATH にあれば、このリポジトリの Claude Code プラグインが
`fission-cli` スキルと MCP サーバーを追加します:

```text
/plugin marketplace add fission-systems/Fission
/plugin install fission@fission
```

Claude Desktop(または MCP バンドルをインストールできる他のクライアント)では、
[最新リリース](https://github.com/fission-systems/Fission/releases/latest)の `fission-mcp.mcpb` をダウンロードして開くだけです。
バンドルには macOS、Linux x86_64、Windows x86_64 用の `fission_cli` が入っているので、
ほかに何もインストールする必要はありません。公式の
[MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=fission) にも
`io.github.fission-systems/fission` として登録されており、[Glama](https://glama.ai/mcp/servers/fission-systems/Fission)
にも掲載されています。

MCP サーバーは `fission_cli mcp` です。ツールは `info`、`list_functions`、
`decompile`、`xrefs`、`verify` をはじめ `disassemble`、`strings`、`search`、`call`、
`sandbox`、`fuzz`、`patch` など 27 個で（`call`、`sandbox`、`fuzz` はゲストコードを
エミュレータ内だけで実行します）、それぞれ同名のコマンドを
`--contract v1` で実行してその envelope を返すため、エージェントはコマンドラインと
同じ答えを受け取ります。`fission_cli mcp --tools static` は静的な検査と
デコンパイルの 22 ツールだけを提供します。`verify`、`call`、`sandbox`、`fuzz`、
`patch` を除くため、どのツールもバイナリのコードを（エミュレータ内でも）実行せず、
ファイルも書きません。サーバーだけを追加するには:

```bash
claude mcp add fission -- fission_cli mcp
```

```bash
codex mcp add fission -- fission_cli mcp
```

ほかのクライアントには `{"mcpServers": {"fission": {"command": "fission_cli",
"args": ["mcp"]}}}` を設定します。`SKILL.md` を読むエージェントには、
バイナリからガイドを入れるとインストール済みのバージョンと一致します:

```bash
mkdir -p ~/.codex/skills/fission-cli && fission_cli skill > ~/.codex/skills/fission-cli/SKILL.md
```

それ以外のエージェントには、`AGENTS.md` に「fission_cli を使う前に
`fission_cli skill` を実行する」と書いてください。

## Python SDK

[`fission-python`](https://github.com/fission-systems/fission-python) は、同じ Rust
エンジンを Python 3.9 以上から利用するための公式 SDK です。型付きオブジェクトで
バイナリの読み込み、逆アセンブル、p-code IR、CFG、逆コンパイルを提供し、
セッションはスレッドセーフでキャッシュは容量制限されます:

```bash
pip install fission-python
```

```python
import fission

with fission.load("hello") as binary:
    target = binary.function(name="sum_to")
    print(binary.decompile(target.address).code)
```

SDK は CLI の出力を解析せず、Fission の Rust ライブラリを直接呼び出します。
インストール方法、API の詳細、例については
[SDK README](https://github.com/fission-systems/fission-python#readme) と
[API リファレンス](https://github.com/fission-systems/fission-python/blob/main/docs/api.md)を
参照してください。

## 対応フォーマット

Fission は ELF、PE、Mach-O バイナリと、`--language`・`--base` で読む raw イメージ
(ファームウェア、シェルコード)を読み込みます。`fission_cli languages` は
`--language` が受け付ける SLEIGH 言語 ID を一覧表示します。計測したサポート表と方法は
[`docs/roadmap/1.0-criteria.md`](docs/roadmap/1.0-criteria.md#support-matrix-measured-2026-11-13)
にあります。

| コンテナ | 対応 |
|---|---|
| ELF | 読み込み・解析 |
| PE | 読み込み・解析 |
| Mach-O | 読み込み・解析 |
| raw イメージ | ファームウェアおよびシェルコード (`--language`, `--base`) |

| アーキテクチャ | ターゲット |
|---|---|
| テスト済み (1.0 の約束) | ELF x86-64, x86-32, ARM32/Thumb; PE x64, x86 |
| FreshBench コーパス | ELF x86-64, x86-32, ARM32/Thumb, AArch64 |
| 計測済みベストエフォート | ELF MIPS32 (BE/LE), PPC32, PPC64 LE, RISC-V 64; PE ARM64; Mach-O x86-64, arm64 |
| その他の SLEIGH アーキテクチャ | ベストエフォートで読み込み・逆コンパイル |

ベストエフォートは、計測プローブで読み込みと逆コンパイルができたという意味で、
正しさを保証するものではありません。正しさとエミュレータの根拠は
[`docs/EVALUATION.md`](docs/EVALUATION.md)に別途まとめています。

## 仕組みと計測

ローダー → 静的ファクト → Sleigh による p-code への lift → SSA・正規化・構造化 →
1 本の C ツリー。Fission は Sleigh 仕様を入力データとして読むだけで Ghidra を
実行せず、Ghidra は参考であって正しさの判定基準(oracle)ではありません
([ADR 0017](docs/adr/0017-ghidra-is-not-an-oracle.md))。クレートと担当範囲は
[`docs/PROJECT_MAP.md`](docs/PROJECT_MAP.md)、設計は
[`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) にあります。

出力品質は [FreshBench](docs/BENCHMARK_FRESHBENCH.md) で計測し、意味的な正しさは
実行によって別途検査します(`verify` とエミュレータとの差分テスト、
[`docs/EVALUATION.md`](docs/EVALUATION.md))。リリースノートは
[`docs/changelog/`](docs/changelog/) にあります。

## コントリビュート

まず [`CONTRIBUTING.md`](CONTRIBUTING.md) と [`AGENTS.md`](AGENTS.md) を読んで
ください。逆コンパイル出力への変更は、合成テストが通るかではなく、実際の
バイナリでの計測によって判断します。

```bash
cargo build -p fission-cli --release
cargo nextest run --workspace
cargo fmt --all --check
```

質問やアイデアは [Discussions](https://github.com/fission-systems/Fission/discussions)
へどうぞ。気軽な質問や雑談は [Discord](https://discord.gg/grDMvFfDRx) で。出力が間違っている、または読みにくいバイナリとアドレスが最も役に立つ
[issue](https://github.com/fission-systems/Fission/issues) です。Fission をどう作り、
どう検査しているかの記事は[ブログ](https://fission-systems.dev/blog/)にあります。
機械語と違う動作をする逆コンパイル結果を見つけたら [Break Fission](https://github.com/fission-systems/Fission/blob/main/docs/BREAK_FISSION.md) へ。
確認されると Hall of Fame に名前が載ります。
Fission が役に立ったら [Patreon](https://www.patreon.com/c/Fissionsystem) で支援できます。支援の有無にかかわらず、
すべての機能は無料のオープンソースのままです。

## ライセンス

Apache-2.0。[`LICENSE`](LICENSE)、[`NOTICE`](NOTICE)、
[`THIRD_PARTY.md`](THIRD_PARTY.md) を参照してください。
