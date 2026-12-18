# Fission Studio

A static browser workbench over the [fission-wasm](../../crates/fission-wasm/)
module (ADR 0024). Drop an x86 or x86-64 ELF or PE file, or open one of the two
samples, and work on it in the tab:

- **Functions**: the function list (`list`), filtered by name or address.
- **Decompiled C and disassembly side by side** (`decomp --addr`, `disasm`).
  Clicking a line of C marks its instructions (the decomp payload's
  `line_mappings`); clicking an instruction picks its address for a patch or
  a breakpoint.
- **Verify**: `fission_cli verify`'s verdict on that function (`verify --addr`),
  with the runs checked out of the runs planned, the evidence of any
  disagreement, and the command that reproduces it.
- **Emulator**: Fission's p-code emulator started at the function (`emu.*`):
  step, step back, step over, run to return, continue, breakpoints, registers
  (editable) and memory. Keys: F11, Shift+F11, F10, F5.
  The module also answers the debugger ops of a whole-program run (`emu.create`
  with `args` and `stdin`, `emu.backtrace`, `emu.output`, `emu.maps`,
  `emu.set_watchpoint`, `emu.step_out`, `emu.reverse_continue`, and
  `emu.read_mem` with `partial`; see the module README), and a library call
  with no stub stops the run as `unimplemented:<name>`. The page does not use
  them yet: its panes for them wait for the GUI overhaul, and the page still
  starts at the selected function. Tested on x86-64; other ISAs are
  experimental.
- **Project**: names, signatures, notes and breakpoints (`db.*`), with undo and
  redo. Decisions reach `list` and `decomp` the way `fission_cli` applies a
  `.fission.json` sidecar.
- **Patches**: bytes or NOPs at an address (`patch`), with `fission_cli patch`'s
  checks; revert one or all, download the patched file, and copy the
  equivalent `fission_cli patch` commands. After every patch the page
  decompiles, disassembles and verifies the function again.

Every answer is the JSON payload that `fission_cli … --json` prints for the
same request, made by the same code. The command line and its JSON contract
stay Fission's primary interface. Studio is a browser client of that contract,
not a native GUI (the removed desktop app); see ADR 0024.

The file stays in the tab, and only Fission's own p-code emulator runs it,
inside the module. The page's Content-Security-Policy (`default-src 'self'`,
`connect-src 'self'`) stops it from sending anything to another origin. A meta
tag cannot cover the worker (GitHub Pages sets no headers); the worker fetches
only the module, from the same origin. The patched file is downloaded through a
`blob:` URL made in the page; nothing reads or writes a host file except the
one the person picks and the one they download.

| File | Role |
|---|---|
| `index.html` | The page, its styles (light and dark) and the CSP |
| `app.js` | The workbench: open a file, the panes, the project and patch panels, storage |
| `worker.js` | Owns the module, off the page's thread; streams the download for the progress bar |
| `wasi.js` | A minimal WASI preview1 host: clock, random bytes, stderr, no files |
| `functions.js` | Which `list` entries the page offers: everything but imports, external entries, data and import stubs |
| `verdict.js` | The headline over every verify tier, as message keys: a disagreement in any tier outranks sampled agreement |
| `highlight.js` | C syntax colouring for the decompiled code (tokens only; no `innerHTML`) |
| `bundle.js` | The Studio bundle (below): build, read, check; the `fission_cli patch` command lines |
| `i18n.js` | Every interface string in English, Korean, Japanese and Simplified Chinese |
| `*.test.mjs` | `node --test web/studio/*.test.mjs` (no packages) |

There are no npm packages, no bundler, no CDN and no web fonts: the page names
IBM Plex Sans and Mono first and falls back to the system faces (and the
system CJK faces). The published site is these files plus `fission_wasm.wasm`,
`sample.elf` (`crates/fission-dir/fixtures/ground_truth_fixture.elf`) and
`sample-go.elf` (`crates/fission-loader/fixtures/go_hello_linux_amd64.elf`).

## Languages

English, 한국어, 日本語 and 简体中文, with the terms of the README in each
language. The page picks `?lang=` first, then the choice saved in this
browser, then `navigator.languages`, then English (Traditional Chinese
preferences are not given the Simplified table). The switcher in the header
saves the choice and sets `<html lang>`.

Only interface text is translated. Decompiled C, disassembly, JSON, verdict
categories (`equivalent`, `diverged`, ...), op names and command lines appear
as the module prints them. `i18n.test.mjs` checks that every language has
exactly English's keys and placeholders, and that every key the page names is
defined.

## The Studio bundle

The analysis project is `fission_cli db`'s `.fission.json`, unchanged. Its
schema holds no patches, so the page saves a bundle that carries both, for one
binary:

```json
{
  "format": "fission-studio-project",
  "version": 1,
  "binary": { "name": "app.exe", "sha256": "<64 hex>", "size": 12345 },
  "patches": [ { "address": "0x401000", "bytes": "31 c0 c3" } ],
  "project": { "...": "the .fission.json object" }
}
```

- `binary.sha256` is the SHA-256 of the file as opened, before any patch. A
  bundle is restored only onto that file.
- `patches` are in the order they were made, each the bytes it wrote (a NOP
  patch is recorded as the NOP bytes). Restoring makes them again with the
  `patch` op, so with `fission_cli patch`'s checks.
- `project` is `null` when nothing is recorded. It stays bound (its
  `binary_hash`) to the binary as loaded before any patch, as `fission_cli db`
  would bind it next to the original file; patches never move addresses, so
  the module applies it to the patched program as well
  (`crates/fission-wasm/README.md`, "Analysis project ops").

The project panel exports either the `.fission.json` alone (for
`fission_cli db` next to the original binary) or the whole bundle, and imports
either.

## Storage

Everything stays in this browser's `localStorage`:

| Key | Holds |
|---|---|
| `fission-studio:bundle:<sha256>` | The bundle for the file with that SHA-256, saved after every change, with the time it was saved |
| `fission-studio:lang` | The chosen language |
| `fission-studio:theme` | `auto`, `light` or `dark` |

Opening a file with a saved bundle offers to restore it; nothing is restored
without that click. If storage is unavailable or full, the page keeps working
and says the work is not saved.

## Run it locally

```bash
rustup target add wasm32-wasip1
# zstd-sys compiles C: point clang at a WASI sysroot (wasi-sdk's wasi-sysroot)
export CFLAGS_wasm32_wasip1=--sysroot=/path/to/wasi-sysroot
cargo build --profile quick-release -p fission-wasm --target wasm32-wasip1
mkdir -p /tmp/studio-site
cp web/studio/index.html web/studio/*.js /tmp/studio-site/
cp target/wasm32-wasip1/quick-release/fission_wasm.wasm /tmp/studio-site/
cp crates/fission-dir/fixtures/ground_truth_fixture.elf /tmp/studio-site/sample.elf
cp crates/fission-loader/fixtures/go_hello_linux_amd64.elf /tmp/studio-site/sample-go.elf
python3 -m http.server 8765 --bind 127.0.0.1 --directory /tmp/studio-site
node --test web/studio/*.test.mjs
```

Then open <http://127.0.0.1:8765/> (add `?lang=ko`, `ja` or `zh-CN` to pick a
language). On macOS, Homebrew's clang has the wasm backend; set
`CC_wasm32_wasip1` and `AR_wasm32_wasip1` to its `clang` and `llvm-ar` if
Apple's clang is first on the path. Without a WASI sysroot, `zig cc` also
works: a two-line wrapper that runs `zig cc -target wasm32-wasi "$@"` (dropping
cargo's `--target=` flag) as `CC_wasm32_wasip1`, and `zig ar` as
`AR_wasm32_wasip1`.

## Deploying studio.fission-systems.dev

[`.github/workflows/studio-pages.yml`](../../.github/workflows/studio-pages.yml)
builds the site. In this repository it only builds and smoke-tests: a pull
request that touches `web/studio/` runs it. It deploys only when a caller passes
`deploy: true`.

This repository's Pages site is already docs.fission-systems.dev, and a
repository serves one site on one custom domain. So studio.fission-systems.dev
comes from a separate repository that calls the workflow. The call deploys to
the calling repository's Pages, so no token or secret crosses repositories.

The owner's steps:

1. **Create a public repository**, for example `fission-systems/studio`, holding
   one file, `.github/workflows/deploy.yml`:

   ```yaml
   name: Deploy studio.fission-systems.dev
   on:
     schedule:
       - cron: "23 4 * * *"   # nightly, from Fission's main
     workflow_dispatch:
   permissions:
     contents: read
     pages: write
     id-token: write
   concurrency:
     group: pages
     cancel-in-progress: false
   jobs:
     site:
       uses: fission-systems/Fission/.github/workflows/studio-pages.yml@main
       with:
         deploy: true
         # ref: v0.7.0        # pin the demo to a release instead of main
         # processors: x86    # FISSION_WASM_PROCESSORS
   ```

2. **Settings → Pages** in that repository:
   - Under "Build and deployment", set Source to **GitHub Actions**.
   - Set Custom domain to `studio.fission-systems.dev`, and tick **Enforce
     HTTPS** once the certificate is issued.
3. **DNS at Porkbun**: add a `CNAME` record from `studio` to
   `fission-systems.github.io`.
4. **Actions → Deploy studio.fission-systems.dev → Run workflow** for the first
   deploy. After that, it runs nightly.

The release build of the module is about 27 MB raw and 14 MB with gzip
(`crates/fission-wasm/README.md`). GitHub Pages compresses `application/wasm`
on the fly (measured on another Pages site: a 628,731-byte module arrived as
212,896 bytes of gzip), so the site ships the plain `.wasm`. Whether that holds
at 27 MB is checked once the site is up:
`curl -sSI -H 'Accept-Encoding: gzip' https://studio.fission-systems.dev/fission_wasm.wasm`
should show `content-encoding: gzip`. The build job's summary lists the size of
every file it publishes.
