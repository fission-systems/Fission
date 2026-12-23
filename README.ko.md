<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fission-systems/Fission/main/docs/assets/branding/fission-logo-dark.svg" />
  <img src="https://raw.githubusercontent.com/fission-systems/Fission/main/docs/assets/branding/fission-logo.svg" alt="Fission" width="760" />
</picture>

**에이전트와 스크립트를 위해 만든 바이너리 분석 툴킷.**

ELF·PE·Mach-O · 디스어셈블, 디컴파일, 에뮬레이션, 퍼징, 검증 · 버전 관리되는 JSON 계약과 MCP 서버

[![CI](https://github.com/fission-systems/Fission/actions/workflows/ci.yml/badge.svg)](https://github.com/fission-systems/Fission/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/fission-systems/Fission?sort=semver)](https://github.com/fission-systems/Fission/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/fission-systems/Fission/total?color=7059F6)](https://github.com/fission-systems/Fission/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Linux_%7C_macOS_%7C_Windows_%7C_Android-informational)](https://github.com/fission-systems/Fission/releases/latest)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/fission-systems/Fission/badge)](https://scorecard.dev/viewer/?uri=github.com/fission-systems/Fission)
[![브라우저에서 써 보기](https://img.shields.io/badge/try_it-in_your_browser-7059F6)](https://studio.fission-systems.dev)
[![Discussions](https://img.shields.io/github/discussions/fission-systems/Fission?color=7059F6)](https://github.com/fission-systems/Fission/discussions)
[![Discord](https://img.shields.io/badge/Discord-join-5865F2?logo=discord&logoColor=white)](https://discord.gg/grDMvFfDRx)
[![Patreon](https://img.shields.io/badge/Patreon-support-F96854?logo=patreon&logoColor=white)](https://www.patreon.com/c/Fissionsystem)

[**웹사이트**](https://fission-systems.dev) · [**문서**](https://docs.fission-systems.dev) · [**Studio**](https://studio.fission-systems.dev) · [**블로그**](https://fission-systems.dev/blog/) · [**FreshBench**](https://bench.fission-systems.dev) · [**Discussions**](https://github.com/fission-systems/Fission/discussions) · [**Discord**](https://discord.gg/grDMvFfDRx) · [**Patreon**](https://www.patreon.com/c/Fissionsystem)

[English](README.md) · **한국어** · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

</div>

> 이 문서는 [README.md](README.md)의 번역본입니다. 내용이 다르면 영문판이 기준입니다.

---

Fission은 ELF, PE, Mach-O 바이너리를 분석합니다. 기계어는 Ghidra의 Sleigh
프로세서 명세로 lift하고, 그 이후는 모두 Fission 자체의 Rust 코드가
처리합니다. 디스어셈블리, 상호 참조와 호출 그래프, 함수 식별과 타입 복원,
C 디컴파일러, 함수 하나나 프로그램 전체를 샌드박스에서 실행하는 에뮬레이터,
커버리지 기반 퍼징, 그리고 디컴파일한 C를 기계어와 대조해 검사하는 `verify`가
여기에 들어갑니다. 주 인터페이스는
`fission_cli` 명령줄이며, 에이전트와 스크립트를 위한 버전 관리되는 JSON 계약을
제공합니다. 네이티브 데스크톱 GUI는 의도적으로 두지 않습니다.
[Fission Studio](https://studio.fission-systems.dev)는 같은 엔진을 WebAssembly로
컴파일해 브라우저에서 실행합니다.

<p align="center">
  <img src="docs/assets/demo/fission-demo.gif" alt="작은 x86-64 Linux 샘플에 대한 fission_cli 실행: 함수 목록, 소스와 나란히 놓은 switch 디컴파일, 같은 호출의 JSON 계약 출력, 에뮬레이터에서 결과를 검사하는 verify" width="900" />
</p>

영상 속 모든 명령과 출력은 현재 CLI를 실제로 실행해 스크립트로 캡처한 것이고,
Remotion으로 애니메이션만 입혔습니다. 다시 입력하거나 편집한 내용은 없습니다.
샘플, 캡처 스크립트, 영상 소스는 [`docs/assets/demo/`](docs/assets/demo/)에
있습니다([MP4](docs/assets/demo/fission-demo.mp4)로도 볼 수 있습니다).

## 특징

- **에이전트를 위해 만들었습니다.** `--contract v1 --json`은 JSON 봉투 하나와
  타입이 정해진 종료 코드를 돌려줍니다. `fission_cli schema`는 그 JSON Schema를,
  `fission_cli skill`은 바이너리에 컴파일된 사용 가이드를 출력하고,
  `fission_cli mcp`는 Claude Code, Codex 등을 위한
  [MCP 서버](#claude-code-codex-및-기타-mcp-클라이언트)입니다.
- **실행해서 검사합니다.** `fission_cli verify`는 디컴파일된 함수를 해석 실행하고
  원래 기계어를 Fission 자체 에뮬레이터에서 같은 입력으로 실행한 뒤, 반환값·호출·
  저장을 비교합니다. 결과는 Equivalent 또는 Diverged이며, 검사한 실행 횟수를 함께
  보고합니다([동작 방식](https://fission-systems.dev/blog/checking-a-decompiler-by-running-it.html)).
- **자체 Rust 파이프라인.** Sleigh 프로세서 명세는 데이터로 읽고, lift 이후는
  모두 Fission 자체 코드입니다. Ghidra를 실행하지 않습니다.
- **분석 흐름 전체.** 디스어셈블리, 상호 참조, 호출 그래프, 패치, 스크립팅,
  에뮬레이터 샌드박스, 퍼저, 디버거, 그리고 실행 취소·다시 실행을 지원하는 분석
  프로젝트(이름, 시그니처, 메모).
- **어디서나 실행됩니다.** Linux, macOS, Windows, Android(Termux), 그리고
  브라우저. Homebrew, deb/rpm, Nix, Cargo, 설치 스크립트로 설치합니다.
- **공개적으로 측정합니다.** 출력 품질은 어떤 디컴파일러도 튜닝에 쓰지 않은 C
  프로젝트 코퍼스인 [FreshBench](https://bench.fission-systems.dev)로 채점하고,
  정확성은 실행으로 따로 측정합니다.

## 설치 없이 써 보기

[Fission Studio](https://studio.fission-systems.dev)는 브라우저에서 돌아가는 같은
엔진입니다. 작은 ELF나 PE 파일을 끌어다 놓거나 내장 샘플을 열면 함수 목록,
디컴파일된 C, `verify`의 판정을 볼 수 있습니다. 파일은 탭 안에만 있습니다.
아무것도 업로드되지 않고, 파일을 실행하는 것은 Fission 자체 에뮬레이터뿐입니다.

> **신뢰할 수 없는 바이너리.** Fission은 입력 파일을 데이터로 다룹니다. `call`,
> `sandbox`, `fuzz`, `verify`는 게스트 코드를 호스트에서 직접 실행하지 않고
> Fission 자체 에뮬레이터 안에서 명령어 예산을 두고 실행하며, `patch`는 원본을
> 덮어쓰지 않고 새 파일을 씁니다. 샘플 처리 규칙은
> [`docs/MALWARE_SAMPLE_POLICY.md`](docs/MALWARE_SAMPLE_POLICY.md)에 있고,
> 취약점은 [`SECURITY.md`](SECURITY.md)에 따라 비공개로 제보해 주세요.

## 설치

모든 설치 방법과 플랫폼별 선택 도구는
<https://fission-systems.dev/install/>에 있습니다.

- **Homebrew**(macOS, Linux): `brew install fission-systems/tap/fission-cli`
- **설치 스크립트**(macOS, Linux, Android/Termux): `curl -fsSL https://raw.githubusercontent.com/fission-systems/Fission/main/install.sh | sh`. `~/.local`에 설치하고 다운로드한 파일의 SHA-256을 검증합니다. `FISSION_PREFIX`로 설치 경로를, `FISSION_VERSION`으로 릴리스 태그를 지정할 수 있습니다.
- **릴리스 아카이브**(아래 6개 타깃): 아무 곳에나 풀고 `bin/fission_cli`를 실행합니다.
- **Linux 패키지**(x86-64, arm64): [최신 릴리스](https://github.com/fission-systems/Fission/releases/latest)의 `.deb`와 `.rpm`; 아래를 참고하세요.
- **Cargo**(소스): `cargo install --locked --git https://github.com/fission-systems/Fission --tag "$TAG" fission-cli`.
- **Nix**(flakes, 소스): `nix run github:fission-systems/Fission -- --version` 또는 `nix profile install github:fission-systems/Fission`.

[릴리스 페이지](https://github.com/fission-systems/Fission/releases/latest)의 **릴리스 타깃**:

| 타깃 | 아카이브 / 패키지 |
|---|---|
| Linux x86-64 | `.tar.gz`; `fission-cli_amd64.deb`, `fission-cli.x86_64.rpm` |
| Linux arm64 | `.tar.gz`; `fission-cli_arm64.deb`, `fission-cli.aarch64.rpm` |
| Android arm64(Termux) | `.tar.gz` 또는 설치 스크립트 |
| macOS Apple silicon | `.tar.gz`; Homebrew 또는 설치 스크립트 |
| macOS Intel | `.tar.gz`; Homebrew 또는 설치 스크립트 |
| Windows x64 | `.zip` |

v0.8.0부터 바이너리가 리소스를 직접 담고 있습니다. v0.8.0 이전 릴리스 관련 안내는
[docs/DISTRIBUTION.md](docs/DISTRIBUTION.md#releases-before-v080)에 있습니다.
`fission_cli resources status`로 리소스를 어디서 찾았는지 확인할 수 있습니다.

**Linux 패키지**: v0.5.0 이후 릴리스에는 x86-64·arm64용 `.deb`와 `.rpm`이
첨부되며 `/usr` 아래에 설치됩니다(glibc 2.35 이상: Debian 12, Ubuntu 22.04,
Fedora 36, openSUSE Tumbleweed 이후). arm64에서는 `fission-cli_arm64.deb` 또는
`fission-cli.aarch64.rpm`을 쓰세요.

```bash
curl -fsSLO https://github.com/fission-systems/Fission/releases/latest/download/fission-cli_amd64.deb
sudo apt install ./fission-cli_amd64.deb
# 또는
sudo dnf install https://github.com/fission-systems/Fission/releases/latest/download/fission-cli.x86_64.rpm
```

**다운로드 검증.** 모든 릴리스는 각 자산의 SHA-256을 `SHA256SUMS`에 싣고,
릴리스 워크플로가 빌드 출처(커밋과 워크플로 실행)에 서명한 증명을 첨부합니다.
손으로 받은 아카이브나 패키지는 설치 전에 둘 다 확인하세요:

```bash
sha256sum --ignore-missing -c SHA256SUMS      # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
gh attestation verify fission-x86_64-unknown-linux-gnu.tar.gz --repo fission-systems/Fission
```

그 밖의 배포 채널과 상태: [docs/DISTRIBUTION.md](docs/DISTRIBUTION.md).

**Cargo**는 소스에서 빌드하며, `TAG`로 릴리스를 고릅니다:

```bash
TAG=$(curl -fsSL https://api.github.com/repos/fission-systems/Fission/releases/latest \
  | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p')
cargo install --locked --git https://github.com/fission-systems/Fission --tag "$TAG" fission-cli
```

**cargo binstall**은 컴파일 대신 릴리스 아카이브를 내려받습니다:

```bash
cargo binstall fission-cli --git https://github.com/fission-systems/Fission --bin fission_cli
```

## 빠른 시작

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

x86-64 Linux용 `-O1`로 컴파일했습니다(`zig cc -target x86_64-linux-gnu -O1 -fno-inline -o hello hello.c`.
zig 0.15.2. 어떤 컴파일러든 되며 주소는 달라집니다):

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

컴파일러가 루프를 닫힌 식으로 바꿨고, 출력은 소스가 아니라 바이너리가 실제로 하는
일을 보여 줍니다. `decomp hello --all`은 모든 함수를, `disasm`은 명령어를 출력합니다.

`verify`는 디컴파일된 C와 원본 기계어를 Fission 에뮬레이터에서 같은 입력으로 실행해
결과를 비교합니다:

```text
$ fission_cli verify hello --addr 0x10014e0 --tier ground-truth
ground_truth: Equivalent { checked: 256 } (256/256 checked)
```

교차 참조, 호출 그래프, 패치, 스크립팅, 에뮬레이터 샌드박스, 디버깅, 그리고
디컴파일 결과를 에뮬레이션한 기계어와 비교하는 `verify`까지 모든 명령은
[`docs/CLI.md`](docs/CLI.md)에 있습니다.

## 에이전트와 스크립트용

`--contract v1`과 `--json`을 함께 주면 stdout에 JSON envelope 하나와 타입이
정해진 종료 코드(0 ok, 1 failed, 2 usage, 3 input, 4 partial, 5 timeout,
6 environment, 70 internal)를 돌려줍니다:

```bash
fission_cli --contract v1 decomp hello --name sum_to --json
```

명령의 전체 응답은 envelope 하나이며, `jq`로 안정적인 필드만 추리면 다음과 같습니다:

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

`fission_cli schema`는 envelope의 JSON Schema를, `fission_cli schema
--error-codes`는 안정된 오류 코드 목록을, `fission_cli skill`은 바이너리에
내장된 사용 가이드를 출력합니다. 계약 문서는
[`docs/CLI.md`](docs/CLI.md#machine-contract---contract-v1), 스키마는
[`docs/schemas/`](docs/schemas/)에 있습니다.

### Claude Code, Codex 및 기타 MCP 클라이언트

<p align="center">
  <img src="docs/assets/demo/fission-agent-demo.gif" alt="Claude Code가 fission_cli mcp로 작은 x86-64 Linux crackme를 푸는 모습: 함수 목록, check_key 디컴파일, python3로 검사를 역산해 키를 구하고, 바이너리를 실행해 Access granted 출력" width="900" />
</p>

위 영상에서 실제 Claude Code 세션은 바이너리와 이 MCP 서버만 받습니다. 키 검사
함수를 디컴파일하고, 그 검사를 역산한 뒤, 찾은 키로 프로그램을 실행합니다.
재생되는 프롬프트, 도구 호출, 결과는 모두 캡처된 텍스트 그대로이며, crackme
소스와 세션, 캡처 스크립트는 [`docs/assets/demo/`](docs/assets/demo/)에
있습니다([MP4](docs/assets/demo/fission-agent-demo.mp4)로도 볼 수 있습니다).

`fission_cli`가 PATH에 있으면, 이 저장소의 Claude Code 플러그인이
`fission-cli` 스킬과 MCP 서버를 추가합니다:

```text
/plugin marketplace add fission-systems/Fission
/plugin install fission@fission
```

Claude Desktop(또는 MCP 번들을 설치하는 다른 클라이언트)에서는
[최신 릴리스](https://github.com/fission-systems/Fission/releases/latest)의 `fission-mcp.mcpb`를 내려받아 열면 됩니다. 번들에
macOS, Linux x86_64, Windows x86_64용 `fission_cli`가 들어 있어 따로 설치할
것이 없습니다. 공식 [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=fission)에도
`io.github.fission-systems/fission`으로 올라 있고, [Glama](https://glama.ai/mcp/servers/fission-systems/Fission)에도
등록되어 있습니다.

MCP 서버는 `fission_cli mcp`입니다. 도구는 `info`, `list_functions`,
`decompile`, `xrefs`, `verify`를 비롯해 `disassemble`, `strings`, `search`, `call`,
`sandbox`, `fuzz`, `patch` 등 27개이며(`call`, `sandbox`, `fuzz`는 게스트 코드를
에뮬레이터 안에서만 실행합니다), 각각 이름에 해당하는 명령을
`--contract v1`으로 실행해 그 envelope을 돌려주므로 에이전트는 명령줄과 같은
답을 받습니다. `fission_cli mcp --tools static`은 정적 검사와 디컴파일 도구
22개만 제공합니다. `verify`, `call`, `sandbox`, `fuzz`, `patch`를 빼므로 어떤
도구도 바이너리의 코드를 실행하지 않고(에뮬레이터 안에서도), 파일을 쓰지도
않습니다. 서버만 추가하려면:

```bash
claude mcp add fission -- fission_cli mcp
```

```bash
codex mcp add fission -- fission_cli mcp
```

다른 클라이언트에는 `{"mcpServers": {"fission": {"command": "fission_cli",
"args": ["mcp"]}}}`를 넣습니다. `SKILL.md` 파일을 읽는 에이전트에는
바이너리에서 가이드를 설치하면 설치된 버전과 항상 일치합니다:

```bash
mkdir -p ~/.codex/skills/fission-cli && fission_cli skill > ~/.codex/skills/fission-cli/SKILL.md
```

그 밖의 에이전트에는 `AGENTS.md`에 "fission_cli를 쓰기 전에 `fission_cli skill`을
실행하라"를 추가하세요.

## Python SDK

[`fission-python`](https://github.com/fission-systems/fission-python)은 같은 Rust
엔진을 위한 공식 Python SDK입니다. Python 3.9 이상을 지원하며, 타입이 지정된
객체로 바이너리 로딩, 디스어셈블리, p-code IR, CFG, 디컴파일을 제공합니다.
세션은 스레드 안전하며 캐시 크기가 제한됩니다:

```bash
pip install fission-python
```

```python
import fission

with fission.load("hello") as binary:
    target = binary.function(name="sum_to")
    print(binary.decompile(target.address).code)
```

SDK는 CLI 출력을 파싱하지 않고 Fission의 Rust 라이브러리를 직접 호출합니다.
설치 옵션, 전체 API와 예제는 [SDK README](https://github.com/fission-systems/fission-python#readme)와
[API 레퍼런스](https://github.com/fission-systems/fission-python/blob/main/docs/api.md)를
참고하세요.

## 지원 형식

Fission은 ELF, PE, Mach-O 바이너리와 `--language`·`--base`로 읽는 raw 이미지
(펌웨어, 셸코드)를 로드합니다. `fission_cli languages`는 `--language`가 받는
SLEIGH 언어 ID 목록을 보여 줍니다. 측정한 지원 매트릭스와 방법은
[`docs/roadmap/1.0-criteria.md`](docs/roadmap/1.0-criteria.md#support-matrix-measured-2026-11-13)에
있습니다.

| 컨테이너 | 지원 |
|---|---|
| ELF | 로드 및 분석 |
| PE | 로드 및 분석 |
| Mach-O | 로드 및 분석 |
| Raw 이미지 | 펌웨어 및 셸코드 (`--language`, `--base`) |

| 아키텍처 지원 | 대상 |
|---|---|
| 테스트됨 (1.0 약속) | ELF x86-64, x86-32, ARM32/Thumb; PE x64, x86 |
| FreshBench 코퍼스 | ELF x86-64, x86-32, ARM32/Thumb, AArch64 |
| 측정된 best-effort | ELF MIPS32 (BE/LE), PPC32, PPC64 LE, RISC-V 64; PE ARM64; Mach-O x86-64, arm64 |
| 그 밖의 SLEIGH 아키텍처 | Best-effort 로드·디컴파일 |

Best-effort는 측정 probe에서 아키텍처가 로드되고 디컴파일된다는 뜻이며 정확성을
보증하지는 않습니다. 정확성과 에뮬레이터 근거는
[`docs/EVALUATION.md`](docs/EVALUATION.md)에 별도로 정리되어 있습니다.

## 동작 방식과 측정

로더 → 정적 사실 → Sleigh로 p-code lift → SSA·정규화·구조화 → 하나의 C 트리.
Fission은 Sleigh 명세를 입력 데이터로 읽을 뿐 Ghidra를 실행하지 않으며,
Ghidra는 참고 대상이지 정답 판정 기준(oracle)이 아닙니다
([ADR 0017](docs/adr/0017-ghidra-is-not-an-oracle.md)). 크레이트와 소유 범위는
[`docs/PROJECT_MAP.md`](docs/PROJECT_MAP.md), 설계는
[`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md)에 있습니다.

출력 품질은 [FreshBench](docs/BENCHMARK_FRESHBENCH.md)로 측정하고, 의미적
정확성은 실행으로 따로 검사합니다(`verify`와 에뮬레이터 차분 테스트,
[`docs/EVALUATION.md`](docs/EVALUATION.md)). 릴리스 노트는
[`docs/changelog/`](docs/changelog/)에 있습니다.

## 기여

먼저 [`CONTRIBUTING.md`](CONTRIBUTING.md)와 [`AGENTS.md`](AGENTS.md)를 읽어
주세요. 디컴파일 출력의 변경은 합성 테스트 통과가 아니라 실제 바이너리에서의
측정으로 판단합니다.

```bash
cargo build -p fission-cli --release
cargo nextest run --workspace
cargo fmt --all --check
```

질문과 아이디어는 [Discussions](https://github.com/fission-systems/Fission/discussions)에
남겨 주세요. 가벼운 질문과 대화는 [Discord](https://discord.gg/grDMvFfDRx)에서 할 수 있습니다. 출력이 틀렸거나 읽기 어려운 바이너리와 주소가 가장 유용한
[이슈](https://github.com/fission-systems/Fission/issues)입니다. Fission을 어떻게
만들고 검사하는지에 대한 글은 [블로그](https://fission-systems.dev/blog/)에 있습니다.
기계어와 다르게 동작하는 디컴파일 결과를 찾았다면 [Break Fission](https://github.com/fission-systems/Fission/blob/main/docs/BREAK_FISSION.md)에 제보해 주세요.
확인되면 Hall of Fame에 이름이 올라갑니다.
Fission이 쓸모 있었다면 [Patreon](https://www.patreon.com/c/Fissionsystem)에서 후원할 수 있습니다. 후원과 관계없이
모든 기능은 무료이고 오픈 소스로 남습니다.

## 라이선스

Apache-2.0. [`LICENSE`](LICENSE), [`NOTICE`](NOTICE),
[`THIRD_PARTY.md`](THIRD_PARTY.md)를 참고하세요.
