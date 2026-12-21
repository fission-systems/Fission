// Smoke test of the fission-wasm module under node's WASI, with no
// directory preopened: every resource comes from inside the module.
//
//   node crates/fission-wasm/tests/node/smoke.mjs <fission_wasm.wasm> <fixture.elf> [go.elf] [compress.elf]
//
// Runs the sequences `tests/integration.rs` runs natively: load, info, list,
// disasm, decomp, verify, then an emulator session that calls sum_bytes(buf, 5)
// with a breakpoint, a single step, a reverse step and register/memory
// reads, then the project (`db.*`) and patch ops. Also logs every
// filesystem call the module makes: none may reach for a resource or a
// cache (those are compiled in or kept in memory), and none may write.
//
// With a third argument (crates/fission-loader/fixtures/go_hello_linux_amd64.elf),
// also loads that Go binary: the studio page must offer its functions, which
// carry no `kind`, and a second `verify` of one function must reuse what the
// first built and answer the same.
//
// With a fourth argument (crates/fission-emulator/fixtures/compress_o2_stripped.elf),
// also runs the debugger acceptance sequence: a 1,500-byte argument crashes the
// program with SIGSEGV, the watched saved-return slot is reverse-continued to
// the write that clobbered it, and that write is `strcpy`'s.
//
// Prints a sha256 of every list, decomp and verify response, timing fields
// left out, so two builds can be compared for identical output from their logs.
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WASI } from "node:wasi";
import assert from "node:assert/strict";

const [wasmPath, fixturePath, goPath, compressPath] = process.argv.slice(2);
if (!wasmPath || !fixturePath) {
  console.error("usage: smoke.mjs <fission_wasm.wasm> <fixture.elf> [go.elf] [compress.elf]");
  process.exit(2);
}

// An empty directory preopened as "/": with nothing preopened, wasi-libc
// fails a path lookup without asking the host, so a stray read would go
// unseen. With a root to resolve against, every lookup reaches the host,
// is logged here with its path, and finds nothing.
const emptyRoot = mkdtempSync(join(tmpdir(), "fission-wasm-root-"));
const wasi = new WASI({
  version: "preview1",
  args: ["fission-wasm"],
  env: {},
  preopens: { "/": emptyRoot },
});
const fsCalls = [];
let memoryView = () => new Uint8Array();
const imports = wasi.getImportObject();
const preview1 = imports.wasi_snapshot_preview1;
// Where each path_* import takes its path: (pointer, length) argument index.
const pathArgument = { path_open: 2, path_filestat_get: 2, path_filestat_set_times: 2, path_link: 2 };
for (const name of Object.keys(preview1)) {
  if (name.startsWith("path_") || name === "fd_readdir") {
    const inner = preview1[name];
    preview1[name] = (...args) => {
      const at = pathArgument[name] ?? 1;
      const path = name === "fd_readdir"
        ? `<fd ${args[0]}>`
        : new TextDecoder().decode(memoryView().slice(args[at], args[at] + args[at + 1]));
      fsCalls.push(`${name} ${path}`);
      return inner(...args);
    };
  }
}

const module = await WebAssembly.compile(readFileSync(wasmPath));
const instance = await WebAssembly.instantiate(module, imports);
wasi.initialize(instance);
const x = instance.exports;
memoryView = () => new Uint8Array(x.memory.buffer);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function put(bytes) {
  const ptr = x.fission_alloc(bytes.length);
  new Uint8Array(x.memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
}

let lastMs = 0;
const digests = [];
function call(request, data = new Uint8Array()) {
  const req = encoder.encode(JSON.stringify(request));
  const reqPtr = put(req);
  const dataPtr = data.length ? put(data) : 0;
  const started = performance.now();
  const status = x.fission_call(reqPtr, req.length, dataPtr, data.length);
  const ms = performance.now() - started;
  lastMs = ms;
  x.fission_free(reqPtr, req.length);
  if (data.length) x.fission_free(dataPtr, data.length);
  const out = new Uint8Array(x.memory.buffer, x.fission_response_ptr(), x.fission_response_len());
  const response = JSON.parse(decoder.decode(out));
  console.log(`${request.op.padEnd(18)} ${String(Math.round(ms)).padStart(6)} ms  ${response.status}`);
  assert.equal(status, response.status === "ok" ? 0 : 1);
  assert.equal(response.status, "ok", `${JSON.stringify(request)} -> ${JSON.stringify(response)}`);
  if (["list", "decomp", "verify"].includes(request.op)) {
    // Timings (`decomp_sec`, ...) differ from run to run; the rest may not.
    const timing = /_(sec|secs|ms)$/;
    const text = JSON.stringify(response, (key, value) => (timing.test(key) ? undefined : value));
    const sha = createHash("sha256").update(text).digest("hex");
    digests.push(`${JSON.stringify(request)} ${sha}`);
  }
  return response;
}

const SUM_BYTES = "0x201470";
const AFTER_ZERO_TEST = "0x201475";
const START = "0x201690";
const BUFFER = "0x7fffffffec00";

const info = call({ op: "load", name: "fixture.elf" }, new Uint8Array(readFileSync(fixturePath)));
assert.equal(info.result.arch, "x86_64");

const list = call({ op: "list" });
assert.ok(list.result.some((f) => f.name === "sum_bytes" && f.address === SUM_BYTES));

const disasm = call({ op: "disasm", address: SUM_BYTES, count: 3 });
assert.equal(disasm.result.length, 3);
assert.equal(disasm.result[2].address, AFTER_ZERO_TEST);

const decomp = call({ op: "decomp", address: SUM_BYTES });
assert.equal(decomp.result[0].name, "sum_bytes");
assert.ok(decomp.result[0].code.includes("sum_bytes"));

// `verify --addr --json` with the command's defaults (every tier, 256
// ground-truth runs), as the studio page asks for it. The numbers are what the
// native `fission_cli verify` prints for this function: a 32-bit module that
// counted differently would show here.
const verified = call({ op: "verify", address: SUM_BYTES });
const groundTruth = verified.result.tiers.ground_truth;
assert.equal(groundTruth.denominators.planned_runs, 256);
assert.equal(groundTruth.category, "inconclusive");
assert.equal(groundTruth.checked, 253);
assert.equal(groundTruth.denominators.checked_runs, 253);
assert.equal(groundTruth.denominators.agreed_runs, 253);
console.log(`verify ground_truth: ${groundTruth.detail}; symbolic: ${verified.result.symbolic}`);

const created = call({ op: "emu.create" });
assert.equal(created.events[0].event, "process_created");

const rsp = BigInt(call({ op: "emu.read_regs" }).result.registers.rsp) - 8n;
call({ op: "emu.write_mem", address: BUFFER, bytes: "01 02 03 04 05" });
call({ op: "emu.write_mem", address: "0x" + rsp.toString(16), bytes: "9016200000000000" });
for (const [name, value] of [["RSP", "0x" + rsp.toString(16)], ["RDI", BUFFER], ["RSI", 5], ["RIP", SUM_BYTES]]) {
  call({ op: "emu.set_reg", name, value });
}

call({ op: "emu.set_breakpoint", address: AFTER_ZERO_TEST });
const hit = call({ op: "emu.continue" });
assert.equal(hit.result.pc, AFTER_ZERO_TEST);
assert.equal(hit.events[0].event, "breakpoint_hit");
const step = call({ op: "emu.step" });
assert.equal(step.result.pc, "0x201477");
const back = call({ op: "emu.reverse_step" });
assert.equal(back.result.pc, AFTER_ZERO_TEST);
assert.equal(back.result.step, hit.result.step);
assert.equal(call({ op: "emu.read_mem", address: BUFFER, size: 5 }).result.bytes, "0102030405");
assert.equal(call({ op: "emu.run_until", address: START }).result.pc, START);
assert.equal(call({ op: "emu.read_regs" }).result.registers.rax, "0xf");
// `_start` never exits: a bounded continue stops on its budget, as the studio page's does.
const bounded = call({ op: "emu.continue", budget: 1000 });
assert.equal(bounded.result.stop, "instruction-budget");

// The analysis project (`db.*`): a name reaches `list`, undo takes it back,
// and the project text exports and imports back unchanged.
call({ op: "db.name", address: SUM_BYTES, name: "add_up" });
assert.ok(call({ op: "list" }).result.some((f) => f.name === "add_up" && f.address === SUM_BYTES));
call({ op: "db.bp", address: AFTER_ZERO_TEST });
const project = call({ op: "db.export" }).result;
assert.equal(project.file_name, "fixture.elf.fission.json");
call({ op: "db.undo" }); // the breakpoint
call({ op: "db.undo" }); // the name
assert.ok(call({ op: "list" }).result.some((f) => f.name === "sum_bytes"));
call({ op: "db.import", text: project.text });
assert.equal(call({ op: "db.export" }).result.text, project.text);
assert.equal(call({ op: "db.show" }).result.names[SUM_BYTES], "add_up");

// A patch (`mov eax, 42; ret` over sum_bytes) closes the session, reaches
// decomp, and runs in a new one; `export` hands back the patched file as
// base64 and `reset` restores the original.
const patched = call({ op: "patch", address: SUM_BYTES, bytes: "b8 2a 00 00 00 c3" });
assert.equal(patched.result.emulator_session_closed, true);
assert.ok(/0x2a|42/.test(call({ op: "decomp", address: SUM_BYTES }).result[0].code));
call({ op: "emu.create" });
const rsp2 = BigInt(call({ op: "emu.read_regs" }).result.registers.rsp) - 8n;
call({ op: "emu.write_mem", address: "0x" + rsp2.toString(16), bytes: "9016200000000000" });
for (const [name, value] of [["RSP", "0x" + rsp2.toString(16)], ["RIP", SUM_BYTES]]) {
  call({ op: "emu.set_reg", name, value });
}
assert.equal(call({ op: "emu.run_until", address: START, budget: 1000 }).result.pc, START);
assert.equal(call({ op: "emu.read_regs" }).result.registers.rax, "0x2a");
const exported = call({ op: "export" }).result;
const fixtureBytes = readFileSync(fixturePath);
const patchedFile = Buffer.from(exported.base64, "base64");
assert.equal(patchedFile.length, fixtureBytes.length);
assert.deepEqual([...patchedFile.subarray(0x470, 0x476)], [0xb8, 0x2a, 0, 0, 0, 0xc3]);
assert.equal(exported.sha256, createHash("sha256").update(patchedFile).digest("hex"));
assert.equal(exported.original_sha256, createHash("sha256").update(fixtureBytes).digest("hex"));
assert.equal(call({ op: "patches" }).result.patches.length, 1);
call({ op: "reset" });
assert.equal(call({ op: "export" }).result.sha256, exported.original_sha256);
assert.equal(call({ op: "db.show" }).result.names[SUM_BYTES], "add_up", "the project outlives a patch");

if (goPath) {
  const { decompilable } = await import(new URL("../../../../web/studio/functions.js", import.meta.url));
  call({ op: "load", name: "go_hello.elf" }, new Uint8Array(readFileSync(goPath)));
  const offered = call({ op: "list" }).result.filter(decompilable);
  assert.ok(offered.length > 1000, `the studio page would offer ${offered.length} functions`);
  const main = offered.find((f) => f.name === "main.main");
  assert.ok(main, "main.main is offered");
  assert.ok(call({ op: "decomp", address: main.address }).result[0].code.length > 0);
  const request = { op: "verify", address: main.address, tier: "ground-truth", runs: 16 };
  const first = call(request);
  const firstMs = lastMs;
  const second = call(request);
  assert.deepEqual(second.result, first.result, "a repeated verify answers the same");
  const tier = first.result.tiers.ground_truth;
  if (tier.category === "equivalent") {
    assert.equal(tier.checked, tier.denominators.planned_runs, "equivalent requires all planned runs");
  }
  console.log(
    `go: ${offered.length} functions offered; verify main.main ${tier.category}, ` +
      `${Math.round(firstMs)} ms then ${Math.round(lastMs)} ms`,
  );
}

if (compressPath) {
  call({ op: "load", name: "compress.elf" }, new Uint8Array(readFileSync(compressPath)));
  call({ op: "emu.create", args: ["A".repeat(1500)] });
  const crashed = call({ op: "emu.continue", budget: 5_000_000 });
  assert.equal(crashed.result.stop, "signal:11");
  const registers = call({ op: "emu.read_regs" }).result.registers;
  // The faulting `ret` popped the clobbered return address into the pc; the
  // slot it came from is the eight bytes below the stack pointer.
  assert.equal(registers.pc, "0x4141414141414141");
  const slot = "0x" + (BigInt(registers.rsp) - 8n).toString(16);
  const trace = call({ op: "emu.backtrace" }).result;
  assert.equal(trace.action, "backtrace");
  assert.ok(trace.total >= 1);
  const watch = call({ op: "emu.set_watchpoint", address: slot, size: 8 });
  assert.equal(watch.result.kind, "write");
  const found = call({ op: "emu.reverse_continue" });
  assert.equal(found.result.outcome, "hit");
  assert.equal(found.result.hit.procedure, "strcpy");
  assert.equal(found.result.pc, found.result.hit.pc);
  assert.ok(call({ op: "emu.maps" }).result.mappings.length >= 2);
  const partial = call({ op: "emu.read_mem", address: 0, size: 4, partial: true });
  assert.equal(partial.result.bytes, "????????");
  assert.equal(call({ op: "emu.remove_watchpoint", address: slot }).result.action, "remove_memory_breakpoint");
  console.log(`compress: SIGSEGV, slot ${slot} last written by ${found.result.hit.procedure} at ${found.result.hit.pc}`);
}

if (process.env.FISSION_WASM_LOG_FS) {
  for (const line of fsCalls) console.log(`fs: ${line}`);
}
assert.deepEqual(readdirSync(emptyRoot), [], "the module wrote into the preopened root");
rmSync(emptyRoot, { recursive: true });
// Everything the run needs is in the module: a lookup of a SLEIGH spec, a
// Ghidra data file or a cache on the host is a reader that still goes to
// disk. What remains are probes for optional files that override built-in
// data (a config file, an analysis sidecar, a workspace root, signature
// directories); they miss and fall back, as they do on a machine without them.
const resourceLookup = /sleigh|ghidra-data|\.(sla|ldefs|opinion|pspec|cspec|sinc|slaspec)\b|cache|FunctionsThatDoNotReturn|\.hints\b/i;
const resourceCalls = fsCalls.filter((line) => resourceLookup.test(line));
assert.deepEqual(resourceCalls, [], `resources read from the host:\n${resourceCalls.join("\n")}`);
const writes = fsCalls.filter((line) => /^path_(create_directory|rename|unlink_file|remove_directory|symlink|link)/.test(line));
assert.deepEqual(writes, [], `the module wrote to the host:\n${writes.join("\n")}`);
console.log(`optional-file probes that missed: ${fsCalls.length} (FISSION_WASM_LOG_FS=1 lists them)`);
for (const line of digests) console.log(`digest: ${line}`);
const memory = x.memory.buffer.byteLength;
console.log(`ok: all ops answered, rax=0xf, no resource or cache read from the host, linear memory ${memory} bytes`);
