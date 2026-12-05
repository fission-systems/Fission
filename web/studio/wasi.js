// A minimal WASI preview1 host for the fission-wasm module, in the browser.
//
// The module reads no files, writes none and starts no processes or threads
// (crates/fission-wasm/README.md): its resources are compiled in and its
// caches live in its own memory. What it asks of the host is a clock,
// random bytes, stderr for log lines and an empty argument list and
// environment. Nothing is preopened, so wasi-libc fails any path lookup
// before asking the host. Every other import answers ENOSYS (or EBADF for a
// descriptor), and the first call to each is logged.

const ERRNO_SUCCESS = 0;
const ERRNO_BADF = 8;
const ERRNO_NOSYS = 52;
const FILETYPE_CHARACTER_DEVICE = 2;

export class ProcExit extends Error {
  constructor(code) {
    super(`the module exited with code ${code}`);
    this.code = code;
  }
}

export function createWasi({ onLog = (line) => console.log(line) } = {}) {
  let memory = null;
  const view = () => new DataView(memory.buffer);
  const bytes = () => new Uint8Array(memory.buffer);
  const decoder = new TextDecoder();
  const pending = { 1: "", 2: "" };
  const warned = new Set();

  const writeLines = (fd, text) => {
    pending[fd] += text;
    const lines = pending[fd].split("\n");
    pending[fd] = lines.pop();
    for (const line of lines) onLog(line);
  };

  const imports = {
    args_sizes_get(argc, argvBufSize) {
      view().setUint32(argc, 0, true);
      view().setUint32(argvBufSize, 0, true);
      return ERRNO_SUCCESS;
    },
    args_get() {
      return ERRNO_SUCCESS;
    },
    environ_sizes_get(count, bufSize) {
      view().setUint32(count, 0, true);
      view().setUint32(bufSize, 0, true);
      return ERRNO_SUCCESS;
    },
    environ_get() {
      return ERRNO_SUCCESS;
    },
    clock_res_get(_id, resolution) {
      view().setBigUint64(resolution, 1000n, true);
      return ERRNO_SUCCESS;
    },
    clock_time_get(id, _precision, time) {
      // 0 = realtime; 1 = monotonic; 2/3 = process/thread CPU time, which a
      // single-threaded module can read off the monotonic clock.
      const nanos =
        id === 0
          ? BigInt(Date.now()) * 1_000_000n
          : BigInt(Math.round((performance.timeOrigin + performance.now()) * 1e6));
      view().setBigUint64(time, nanos, true);
      return ERRNO_SUCCESS;
    },
    random_get(buf, len) {
      // getRandomValues fills at most 65536 bytes per call.
      for (let offset = 0; offset < len; offset += 65536) {
        const n = Math.min(65536, len - offset);
        crypto.getRandomValues(new Uint8Array(memory.buffer, buf + offset, n));
      }
      return ERRNO_SUCCESS;
    },
    fd_write(fd, iovs, iovsLen, nwritten) {
      if (fd !== 1 && fd !== 2) return ERRNO_BADF;
      let written = 0;
      let text = "";
      for (let i = 0; i < iovsLen; i++) {
        const ptr = view().getUint32(iovs + i * 8, true);
        const len = view().getUint32(iovs + i * 8 + 4, true);
        text += decoder.decode(bytes().slice(ptr, ptr + len));
        written += len;
      }
      writeLines(fd, text);
      view().setUint32(nwritten, written, true);
      return ERRNO_SUCCESS;
    },
    fd_fdstat_get(fd, stat) {
      if (fd > 2) return ERRNO_BADF;
      const v = view();
      v.setUint8(stat, FILETYPE_CHARACTER_DEVICE);
      v.setUint16(stat + 2, 0, true);
      v.setBigUint64(stat + 8, 0xffff_ffffn, true);
      v.setBigUint64(stat + 16, 0xffff_ffffn, true);
      return ERRNO_SUCCESS;
    },
    // Nothing is preopened: descriptor 3 and up do not exist.
    fd_prestat_get() {
      return ERRNO_BADF;
    },
    fd_prestat_dir_name() {
      return ERRNO_BADF;
    },
    fd_close(fd) {
      return fd > 2 ? ERRNO_BADF : ERRNO_SUCCESS;
    },
    sched_yield() {
      return ERRNO_SUCCESS;
    },
    proc_exit(code) {
      throw new ProcExit(code);
    },
    proc_raise() {
      return ERRNO_NOSYS;
    },
    poll_oneoff() {
      return ERRNO_NOSYS;
    },
  };

  const wasi_snapshot_preview1 = new Proxy(imports, {
    get(target, name) {
      if (name in target) return target[name];
      return (...args) => {
        if (!warned.has(name)) {
          warned.add(name);
          onLog(`wasi: ${String(name)} is not provided (answered ENOSYS)`);
        }
        return typeof name === "string" && name.startsWith("fd_") && args[0] > 2
          ? ERRNO_BADF
          : name === "path_open"
            ? ERRNO_BADF
            : ERRNO_NOSYS;
      };
    },
    has() {
      return true;
    },
  });

  return {
    imports: { wasi_snapshot_preview1 },
    // A reactor module (a cdylib) exports `_initialize` instead of `_start`.
    initialize(instance) {
      memory = instance.exports.memory;
      if (!(memory instanceof WebAssembly.Memory)) throw new Error("the module exports no memory");
      instance.exports._initialize?.();
    },
  };
}
