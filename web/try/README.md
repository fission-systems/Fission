# Try page

A static page that runs the [fission-wasm](../../crates/fission-wasm/) module
in the browser. Drop a small binary on it to see:

- its function list (`list`)
- the decompiled C for the function you pick (`decomp --addr`)
- `fission_cli verify`'s verdict on that output (`verify --addr`), with the
  number of runs checked

Every answer is the JSON payload that `fission_cli … --json` prints for the
same request. The file stays in the tab, and only Fission's own p-code
emulator runs it, inside the module. The page's Content-Security-Policy
(`default-src 'self'`, `connect-src 'self'`) stops it from sending anything
to another origin. A meta tag cannot cover the worker (GitHub Pages sets no
headers); the worker fetches only the module, from the same origin. The page
is a demo of the library. It is not a product GUI: Fission is a command-line
tool.

| File | Role |
|---|---|
| `index.html` | The page and its styles |
| `app.js` | Drop/pick a file, then `load`, `list`, `decomp`, `verify`, and the emulator pane (`emu.*`) |
| `verdict.js` | The headline over every verify tier: a disagreement in any tier outranks sampled agreement (`node --test web/try/verdict.test.mjs`) |
| `worker.js` | Owns the module, off the page's thread |
| `wasi.js` | A minimal WASI preview1 host: clock, random bytes, stderr, no files |

There are no npm packages, no bundler and no CDN. The site is these five files
plus `fission_wasm.wasm` and `sample.elf`, a copy of
`crates/fission-dir/testdata/ground_truth_fixture.elf`.

## Run it locally

```bash
rustup target add wasm32-wasip1
# zstd-sys compiles C: point clang at a WASI sysroot (wasi-sdk's wasi-sysroot)
export CFLAGS_wasm32_wasip1=--sysroot=/path/to/wasi-sysroot
cargo build --profile quick-release -p fission-wasm --target wasm32-wasip1
mkdir -p /tmp/try-site
cp web/try/*.html web/try/*.js /tmp/try-site/
cp target/wasm32-wasip1/quick-release/fission_wasm.wasm /tmp/try-site/
cp crates/fission-dir/testdata/ground_truth_fixture.elf /tmp/try-site/sample.elf
python3 -m http.server 8765 --bind 127.0.0.1 --directory /tmp/try-site
```

Then open <http://127.0.0.1:8765/>. On macOS, Homebrew's clang has the wasm
backend; set `CC_wasm32_wasip1` and `AR_wasm32_wasip1` to its `clang` and
`llvm-ar` if Apple's clang is first on the path.

## Deploying try.fission-systems.dev

[`.github/workflows/try-pages.yml`](../../.github/workflows/try-pages.yml)
builds the site. In this repository it only builds and smoke-tests: a pull
request that touches `web/try/` runs it. It deploys only when a caller passes
`deploy: true`.

This repository's Pages site is already docs.fission-systems.dev, and a
repository serves one site on one custom domain. So try.fission-systems.dev
comes from a separate repository that calls the workflow. The call deploys to
the calling repository's Pages, so no token or secret crosses repositories.

The owner's steps:

1. **Create a public repository**, for example `fission-systems/try`, holding
   one file, `.github/workflows/deploy.yml`:

   ```yaml
   name: Deploy try.fission-systems.dev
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
       uses: fission-systems/Fission/.github/workflows/try-pages.yml@main
       with:
         deploy: true
         # ref: v0.7.0        # pin the demo to a release instead of main
         # processors: x86    # FISSION_WASM_PROCESSORS
   ```

2. **Settings → Pages** in that repository:
   - Under "Build and deployment", set Source to **GitHub Actions**.
   - Set Custom domain to `try.fission-systems.dev`, and tick **Enforce
     HTTPS** once the certificate is issued.
3. **DNS at Porkbun**: add a `CNAME` record from `try` to
   `fission-systems.github.io`.
4. **Actions → Deploy try.fission-systems.dev → Run workflow** for the first
   deploy. After that, it runs nightly.

The release build of the module is about 27 MB raw and 14 MB with gzip
(`crates/fission-wasm/README.md`). The build job's summary lists the size of
every file it publishes.
