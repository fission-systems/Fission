<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fission-systems/Fission/main/docs/assets/branding/fission-logo-dark.svg" />
  <img src="https://raw.githubusercontent.com/fission-systems/Fission/main/docs/assets/branding/fission-logo.svg" alt="Fission" width="760" />
</picture>

**为智能体和脚本打造的二进制分析工具包。**

ELF、PE、Mach-O · 反汇编、反编译、模拟执行、模糊测试、验证 · 带版本的 JSON 契约与 MCP 服务器

[![CI](https://github.com/fission-systems/Fission/actions/workflows/ci.yml/badge.svg)](https://github.com/fission-systems/Fission/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fission-systems/Fission?sort=semver)](https://github.com/fission-systems/Fission/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/fission-systems/Fission/total?color=7059F6)](https://github.com/fission-systems/Fission/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Linux_%7C_macOS_%7C_Windows_%7C_Android-informational)](https://github.com/fission-systems/Fission/releases/latest)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/fission-systems/Fission/badge)](https://scorecard.dev/viewer/?uri=github.com/fission-systems/Fission)
[![在浏览器中试用](https://img.shields.io/badge/try_it-in_your_browser-7059F6)](https://studio.fission-systems.dev)
[![Discussions](https://img.shields.io/github/discussions/fission-systems/Fission?color=7059F6)](https://github.com/fission-systems/Fission/discussions)
[![Discord](https://img.shields.io/badge/Discord-join-5865F2?logo=discord&logoColor=white)](https://discord.gg/grDMvFfDRx)
[![Patreon](https://img.shields.io/badge/Patreon-support-F96854?logo=patreon&logoColor=white)](https://www.patreon.com/c/Fissionsystem)

[**官网**](https://fission-systems.dev) · [**文档**](https://docs.fission-systems.dev) · [**Studio**](https://studio.fission-systems.dev) · [**博客**](https://fission-systems.dev/blog/) · [**FreshBench**](https://bench.fission-systems.dev) · [**Discussions**](https://github.com/fission-systems/Fission/discussions) · [**Discord**](https://discord.gg/grDMvFfDRx) · [**Patreon**](https://www.patreon.com/c/Fissionsystem)

[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · **简体中文**

</div>

> 本文是 [README.md](README.md) 的译文。如有出入,以英文版为准。

---

Fission 分析 ELF、PE 和 Mach-O 二进制:机器码通过 Ghidra 的 Sleigh
处理器规范进行 lift,之后的一切都由 Fission 自己的 Rust 代码完成,包括反汇编、
交叉引用与调用图、函数识别与类型恢复、C 反编译器、在沙箱中运行单个函数或整个
程序的模拟器、覆盖率引导的模糊测试,以及将反编译出的 C 与机器码对照检查的
`verify`。它的主要界面是 `fission_cli` 命令行,并为智能体和
脚本提供带版本的 JSON 契约。刻意不提供原生桌面 GUI;
[Fission Studio](https://studio.fission-systems.dev) 把同一引擎编译为 WebAssembly,
在浏览器中运行。

<p align="center">
  <img src="docs/assets/demo/fission-demo.gif" alt="fission_cli 处理一个小型 x86-64 Linux 示例:列出函数,与源码并排反编译一个 switch,以 JSON 契约输出同一调用,再用 verify 在模拟器中检查结果" width="900" />
</p>

其中每条命令和每行输出都来自当前 CLI 的真实运行,由脚本捕获后用 Remotion
制作动画,没有重新输入或编辑。示例、捕获脚本和视频源码在
[`docs/assets/demo/`](docs/assets/demo/)(另有 [MP4](docs/assets/demo/fission-demo.mp4) 版本)。

## 亮点

- **为智能体而建。** `--contract v1 --json` 返回一个 JSON 信封和带类型的退出码;
  `fission_cli schema` 输出其 JSON Schema,`fission_cli skill` 输出编译进二进制的
  使用指南,`fission_cli mcp` 是面向 Claude Code、Codex 等客户端的
  [MCP 服务器](#claude-codecodex-及其他-mcp-客户端)。
- **以运行来检查。** `fission_cli verify` 解释执行反编译出的函数,并在 Fission
  自己的模拟器中用相同输入运行原始机器码,然后比较返回值、调用和存储。结果为
  Equivalent 或 Diverged,并报告检查过的运行次数
  ([原理](https://fission-systems.dev/blog/checking-a-decompiler-by-running-it.html))。
- **自有的 Rust 流水线。** Sleigh 处理器规范作为数据读取;lift 之后全部是
  Fission 自己的代码。它从不运行 Ghidra。
- **完整的分析流程。** 反汇编、交叉引用、调用图、补丁、脚本、模拟器沙箱、
  模糊测试器、调试器,以及支持撤销与重做的分析项目(名称、签名、笔记)。
- **随处可用。** Linux、macOS、Windows、Android(Termux)以及浏览器。可通过
  Homebrew、deb/rpm、Nix、Cargo 或安装脚本安装。
- **公开评测。** 输出质量在 [FreshBench](https://bench.fission-systems.dev) 上评分,
  这是一个没有任何反编译器针对其调优过的 C 项目语料库;正确性则另行通过运行来衡量。

## 无需安装即可试用

[Fission Studio](https://studio.fission-systems.dev) 是运行在浏览器中的同一引擎。
拖入一个小型 ELF 或 PE 文件,或打开内置示例,即可看到函数列表、反编译出的 C
以及 `verify` 的判定。文件只留在标签页中:不会上传任何内容,运行它的只有
Fission 自己的模拟器。

> **不受信任的二进制文件。** Fission 将输入文件视为数据:`call`、`sandbox`、
> `fuzz` 和 `verify` 只在 Fission 自己的模拟器中按指令预算执行客户代码,而不会在
> 主机上原生执行;`patch` 写出新文件,不会覆盖原文件。样本处理规则见
> [`docs/MALWARE_SAMPLE_POLICY.md`](docs/MALWARE_SAMPLE_POLICY.md),
> 漏洞请按 [`SECURITY.md`](SECURITY.md) 私下报告。

## 安装

所有安装选项及按平台推荐的方式见
<https://fission-systems.dev/install/>。

- **Homebrew**(macOS、Linux):`brew install fission-systems/tap/fission-cli`
- **安装脚本**(macOS、Linux、Android/Termux):`curl -fsSL https://raw.githubusercontent.com/fission-systems/Fission/main/install.sh | sh`。安装到 `~/.local` 并校验下载文件的 SHA-256;`FISSION_PREFIX` 可更改安装前缀,`FISSION_VERSION` 可固定发布标签。
- **发布归档**(下表中的 6 个目标):解压到任意位置后运行 `bin/fission_cli`。
- **Linux 软件包**(x86-64、arm64):来自[最新发布](https://github.com/fission-systems/Fission/releases/latest)的 `.deb` 和 `.rpm`;见下文。
- **Cargo**(源码):`cargo install --locked --git https://github.com/fission-systems/Fission --tag "$TAG" fission-cli`。
- **Nix**(flakes、源码):`nix run github:fission-systems/Fission -- --version` 或 `nix profile install github:fission-systems/Fission`。

[发布页面](https://github.com/fission-systems/Fission/releases/latest)上的**发布目标**:

| 目标 | 归档 / 软件包 |
|---|---|
| Linux x86-64 | `.tar.gz`;`fission-cli_amd64.deb`、`fission-cli.x86_64.rpm` |
| Linux arm64 | `.tar.gz`;`fission-cli_arm64.deb`、`fission-cli.aarch64.rpm` |
| Android arm64(Termux) | `.tar.gz` 或安装脚本 |
| macOS Apple silicon | `.tar.gz`;Homebrew 或安装脚本 |
| macOS Intel | `.tar.gz`;Homebrew 或安装脚本 |
| Windows x64 | `.zip` |

从 v0.8.0 起二进制文件自带所需资源;v0.8.0 之前的发布说明见
[docs/DISTRIBUTION.md](docs/DISTRIBUTION.md#releases-before-v080)。
`fission_cli resources status` 会显示程序在哪里找到了资源。

**Linux 软件包**:v0.5.0 之后的发布会附带 x86-64 与 arm64 的 `.deb` 和 `.rpm`,
安装到 `/usr` 下(需要 glibc 2.35 或更新:Debian 12、Ubuntu 22.04、Fedora 36、
openSUSE Tumbleweed 及以后)。arm64 请使用 `fission-cli_arm64.deb` 或
`fission-cli.aarch64.rpm`。

```bash
curl -fsSLO https://github.com/fission-systems/Fission/releases/latest/download/fission-cli_amd64.deb
sudo apt install ./fission-cli_amd64.deb
# 或
sudo dnf install https://github.com/fission-systems/Fission/releases/latest/download/fission-cli.x86_64.rpm
```

**验证下载。** 每个发布都会在 `SHA256SUMS` 中列出各资产的 SHA-256,并由发布工作流
为每个资产附加签名的构建来源证明(提交与工作流运行)。手动下载归档或软件包后、
安装前请检查两者:

```bash
sha256sum --ignore-missing -c SHA256SUMS      # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
gh attestation verify fission-x86_64-unknown-linux-gnu.tar.gz --repo fission-systems/Fission
```

其他分发渠道及其状态:[docs/DISTRIBUTION.md](docs/DISTRIBUTION.md)。

**Cargo** 从源码构建;`TAG` 选择发布版本:

```bash
TAG=$(curl -fsSL https://api.github.com/repos/fission-systems/Fission/releases/latest \
  | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
cargo install --locked --git https://github.com/fission-systems/Fission --tag "$TAG" fission-cli
```

**cargo binstall** 直接下载发布归档而不编译:

```bash
cargo binstall fission-cli --git https://github.com/fission-systems/Fission --bin fission_cli
```

## 快速上手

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

以 `-O1` 为 x86-64 Linux 编译(`zig cc -target x86_64-linux-gnu -O1 -fno-inline -o hello hello.c`;
zig 0.15.2;任何编译器都可以,地址会有所不同):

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

编译器把循环替换成了闭式公式,输出反映的是二进制实际做的事,而不是源码的写法。
`decomp hello --all` 反编译所有函数,`disasm` 显示指令。

`verify` 在 Fission 的模拟器中用相同输入运行反编译出的 C 与原始机器码并比较结果:

```text
$ fission_cli verify hello --addr 0x10014e0 --tier ground-truth
ground_truth: Equivalent { checked: 256 } (256/256 checked)
```

交叉引用、调用图、补丁、脚本、模拟器沙箱、调试,以及将反编译结果与模拟执行的
机器码进行比对的 `verify` 等全部命令,见 [`docs/CLI.md`](docs/CLI.md)。

## 面向智能体与脚本

同时加上 `--contract v1` 和 `--json`,即可在 stdout 得到一个 JSON 信封以及有类型的
退出码(0 ok、1 failed、2 usage、3 input、4 partial、5 timeout、
6 environment、70 internal):

```bash
fission_cli --contract v1 decomp hello --name sum_to --json
```

命令的完整响应是一个信封;用 `jq` 只投影稳定字段如下:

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

`fission_cli schema` 输出信封的 JSON Schema,`fission_cli schema --error-codes`
输出稳定的错误码列表,`fission_cli skill` 输出编译进二进制的使用指南。契约文档见
[`docs/CLI.md`](docs/CLI.md#machine-contract---contract-v1),Schema 文件见
[`docs/schemas/`](docs/schemas/)。

### Claude Code、Codex 及其他 MCP 客户端

<p align="center">
  <img src="docs/assets/demo/fission-agent-demo.gif" alt="Claude Code 通过 fission_cli mcp 破解一个小型 x86-64 Linux crackme:列出函数,反编译 check_key,用 python3 反推校验得到密钥,再运行二进制,输出 Access granted" width="900" />
</p>

上面是一次真实的 Claude Code 会话，它只拿到二进制和这个 MCP 服务器：反编译密钥
校验，反推出密钥，再用该密钥运行程序。回放中的提示、工具调用和结果都是捕获的
原文；crackme 源码、会话记录和捕获脚本都在
[`docs/assets/demo/`](docs/assets/demo/)(另有 [MP4](docs/assets/demo/fission-agent-demo.mp4) 版本)。

只要 `fission_cli` 在 PATH 中，本仓库的 Claude Code 插件就会添加
`fission-cli` 技能和一个 MCP 服务器：

```text
/plugin marketplace add fission-systems/Fission
/plugin install fission@fission
```

在 Claude Desktop(或其他能安装 MCP 包的客户端)中，从[最新发布](https://github.com/fission-systems/Fission/releases/latest)下载
`fission-mcp.mcpb` 并打开即可。包内带有 macOS、Linux x86_64 和 Windows x86_64 的
`fission_cli`，无需另外安装。它也已登记在官方
[MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=fission)，
名称为 `io.github.fission-systems/fission`，也已收录于
[Glama](https://glama.ai/mcp/servers/fission-systems/Fission)。

MCP 服务器是 `fission_cli mcp`。它提供 `info`、`list_functions`、`decompile`、
`xrefs`、`verify`，以及 `disassemble`、`strings`、`search`、`call`、`sandbox`、
`fuzz`、`patch` 等共 27 个工具（`call`、`sandbox`、`fuzz` 只在模拟器内运行客体代码），每个工具以 `--contract v1` 运行同名命令并返回其
envelope，因此智能体得到的答案与命令行相同。`fission_cli mcp --tools static`
只提供静态检查与反编译的 22 个工具：去掉 `verify`、`call`、`sandbox`、`fuzz` 和
`patch`，因此没有工具会运行二进制中的代码（模拟器内也不会），也没有工具写文件。
只添加服务器：

```bash
claude mcp add fission -- fission_cli mcp
```

```bash
codex mcp add fission -- fission_cli mcp
```

其他客户端使用 `{"mcpServers": {"fission": {"command": "fission_cli",
"args": ["mcp"]}}}`。读取 `SKILL.md` 的智能体可以从二进制安装指南，
使其与已安装的版本一致：

```bash
mkdir -p ~/.codex/skills/fission-cli && fission_cli skill > ~/.codex/skills/fission-cli/SKILL.md
```

对其他智能体，在其 `AGENTS.md` 中写上"使用 fission_cli 之前先运行
`fission_cli skill`"。

## Python SDK

[`fission-python`](https://github.com/fission-systems/fission-python) 是同一 Rust
引擎的官方 Python SDK，支持 Python 3.9 及以上版本。它通过类型化对象提供二进制加载、
反汇编、p-code IR、CFG 和反编译功能，会话线程安全且缓存有容量限制：

```bash
pip install fission-python
```

```python
import fission

with fission.load("hello") as binary:
    target = binary.function(name="sum_to")
    print(binary.decompile(target.address).code)
```

SDK 直接调用 Fission 的 Rust 库，而不是解析 CLI 输出。安装选项、完整 API 和示例见
[SDK README](https://github.com/fission-systems/fission-python#readme) 和
[API 参考](https://github.com/fission-systems/fission-python/blob/main/docs/api.md)。

## 支持的格式

Fission 可加载 ELF、PE、Mach-O 二进制,以及通过 `--language` 和 `--base` 读取的原始映像
(固件、shellcode);`fission_cli languages` 列出 `--language` 接受的 SLEIGH 语言 ID。实测的
支持矩阵及方法见
[`docs/roadmap/1.0-criteria.md`](docs/roadmap/1.0-criteria.md#support-matrix-measured-2026-11-13)。

| 容器 | 支持 |
|---|---|
| ELF | 加载并分析 |
| PE | 加载并分析 |
| Mach-O | 加载并分析 |
| 原始映像 | 固件和 shellcode (`--language`, `--base`) |

| 架构支持 | 目标 |
|---|---|
| 已测试(1.0 承诺) | ELF x86-64、x86-32、ARM32/Thumb;PE x64、x86 |
| FreshBench 语料库 | ELF x86-64、x86-32、ARM32/Thumb、AArch64 |
| 已实测评尽力而为 | ELF MIPS32 (BE/LE)、PPC32、PPC64 LE、RISC-V 64;PE ARM64;Mach-O x86-64、arm64 |
| 其他 SLEIGH 架构 | 尽力而为地加载和反编译 |

“尽力而为”仅表示在实测探针中能够加载和反编译,并不保证正确性。正确性与模拟器证据
单独记录在 [`docs/EVALUATION.md`](docs/EVALUATION.md)中。

## 工作原理与评测

加载器 → 静态事实 → 用 Sleigh lift 为 p-code → SSA、规范化与结构化 → 一棵 C 语法树。
Fission 只把 Sleigh 规范当作输入数据读取,并不运行 Ghidra;Ghidra 是参考,而不是
正确性的判定标准(oracle)([ADR 0017](docs/adr/0017-ghidra-is-not-an-oracle.md))。
各 crate 及其职责见 [`docs/PROJECT_MAP.md`](docs/PROJECT_MAP.md),设计见
[`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md)。

输出质量用 [FreshBench](docs/BENCHMARK_FRESHBENCH.md) 评测;语义正确性另行通过执行
检查(`verify` 与模拟器差分测试,[`docs/EVALUATION.md`](docs/EVALUATION.md))。
发布说明见 [`docs/changelog/`](docs/changelog/)。

## 参与贡献

请先阅读 [`CONTRIBUTING.md`](CONTRIBUTING.md) 和 [`AGENTS.md`](AGENTS.md):
对反编译输出的修改以真实二进制上的测量结果为准,而不是以合成测试是否通过为准。

```bash
cargo build -p fission-cli --release
cargo nextest run --workspace
cargo fmt --all --check
```

问题和想法请发到 [Discussions](https://github.com/fission-systems/Fission/discussions)，
简短的问题和闲聊可以来 [Discord](https://discord.gg/grDMvFfDRx)。
最有用的 [issue](https://github.com/fission-systems/Fission/issues) 是一个输出错误或
难以阅读的二进制文件加上地址。关于 Fission 如何构建与检查的文章见
[博客](https://fission-systems.dev/blog/)。
发现反编译出的 C 与机器码行为不一致？请提交到 [Break Fission](https://github.com/fission-systems/Fission/blob/main/docs/BREAK_FISSION.md)，
确认后你的名字会进入 Hall of Fame。
如果 Fission 对你有用，可以在 [Patreon](https://www.patreon.com/c/Fissionsystem) 上支持它；无论是否支持，
所有功能都免费并保持开源。

## 许可证

Apache-2.0。参见 [`LICENSE`](LICENSE)、[`NOTICE`](NOTICE) 和
[`THIRD_PARTY.md`](THIRD_PARTY.md)。
