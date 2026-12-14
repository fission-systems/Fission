// Run the wasm32-wasip1 probe under node:wasi and log every path it asks for.
//
//   node run-wasi.mjs <probe.wasm> <bare|specs|utils> [step...]
//
// bare  : no preopened directory, no environment (what a browser has).
// specs : utils/ preopened read-only-in-practice at /res, and the two
//         resource variables pointed at it; no writable cache root.
// utils : the repository preopened at /fission with FISSION_ROOT, plus a
//         scratch cache root (so every cache write is attempted).
//
// Writes the path log to $PROBE_OUT (default: the working directory).
import fs from 'node:fs';
import path from 'node:path';
import { WASI } from 'node:wasi';

const [wasmPath, mode, ...steps] = process.argv.slice(2);
const REPO = path.resolve(new URL('../../..', import.meta.url).pathname);
const OUT = process.env.PROBE_OUT ?? process.cwd();
const CACHE = path.join(OUT, 'wasi-cache');
const preopens = {}, env = {};
if (mode === 'specs') {
  preopens['/res'] = path.join(REPO, 'utils');
  env.FISSION_SLEIGH_SPEC_DIR = '/res/sleigh-specs';
  env.FISSION_GHIDRA_DATA_DIR = '/res/ghidra-data';
}
if (mode === 'utils') {
  preopens['/fission'] = REPO;
  preopens['/cache'] = CACHE;
  fs.mkdirSync(CACHE, { recursive: true });
  env.FISSION_ROOT = '/fission';
  env.FISSION_SLEIGH_SPEC_DIR = '/fission/utils/sleigh-specs';
  env.FISSION_GHIDRA_DATA_DIR = '/fission/utils/ghidra-data';
  env.FISSION_SLEIGH_CACHE_DIR = '/cache/fission-sleigh';
  env.XDG_CACHE_HOME = '/cache';
  env.HOME = '/cache';
}
const wasi = new WASI({ version: 'preview1', args: ['probe', ...steps], env, preopens, returnOnExit: true });
const imports = wasi.getImportObject();
const w = imports.wasi_snapshot_preview1;
let mem;
const str = (p, l) => Buffer.from(mem.buffer, p, l).toString();
const log = [];
for (const [name, argi] of [['path_open', 2], ['path_filestat_get', 2], ['path_create_directory', 1], ['path_unlink_file', 1], ['path_readlink', 1]]) {
  const orig = w[name];
  w[name] = (...a) => { const r = orig(...a); log.push(`${name} fd=${a[0]} ${str(a[argi], a[argi + 1])} -> errno ${r}`); return r; };
}
const m = await WebAssembly.compile(fs.readFileSync(wasmPath));
const inst = await WebAssembly.instantiate(m, imports);
mem = inst.exports.memory;
const t = performance.now();
let code;
try { code = wasi.start(inst); } catch (e) { console.log('TRAP:', e.message); }
console.error(`exit=${code} wall_ms=${(performance.now() - t).toFixed(0)} peak_mem_bytes=${mem.buffer.byteLength}`);
fs.writeFileSync(path.join(OUT, `wasi-paths-${mode}.log`), log.join('\n') + '\n');
console.error(`path calls logged: ${log.length}`);
