// Runs the fission-wasm module off the page's thread: `load` and `verify`
// take seconds, and the page should keep painting meanwhile.
//
// Messages in:  { id, request, data? }   (data: an ArrayBuffer, for `load`)
// Messages out: { id, response, raw, ms } | { log } | { progress: { loaded, total } }
//             | { compiling } | { ready, bytes } | { fatal }
import { createWasi } from "./wasi.js";

const MODULE_URL = new URL("./fission_wasm.wasm", import.meta.url);

const encoder = new TextEncoder();
const decoder = new TextDecoder();
let exports = null;

// The module, read in chunks so the page can show how far the download is.
// `total` is 0 when unknown: a compressed response's Content-Length counts
// the compressed bytes, and the body arrives decoded.
async function download() {
  const response = await fetch(MODULE_URL);
  if (!response.ok) throw new Error(`fetching ${MODULE_URL.pathname}: HTTP ${response.status}`);
  const length = Number(response.headers.get("content-length")) || 0;
  const encoded = (response.headers.get("content-encoding") ?? "identity") !== "identity";
  const total = encoded ? 0 : length;
  if (!response.body) return new Uint8Array(await response.arrayBuffer());
  const reader = response.body.getReader();
  const chunks = [];
  let loaded = 0;
  let reported = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    loaded += value.length;
    if (loaded - reported >= 256 * 1024) {
      reported = loaded;
      postMessage({ progress: { loaded, total } });
    }
  }
  postMessage({ progress: { loaded, total: total || loaded } });
  const bytes = new Uint8Array(loaded);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.length;
  }
  return bytes;
}

async function instantiate() {
  const wasi = createWasi({ onLog: (log) => postMessage({ log }) });
  const bytes = await download();
  postMessage({ compiling: true });
  const { instance } = await WebAssembly.instantiate(bytes, wasi.imports);
  wasi.initialize(instance);
  exports = instance.exports;
  postMessage({ ready: true, bytes: bytes.byteLength });
}

function put(bytes) {
  const ptr = exports.fission_alloc(bytes.length);
  new Uint8Array(exports.memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
}

function call(request, data) {
  const req = encoder.encode(JSON.stringify(request));
  const reqPtr = put(req);
  const dataPtr = data.length ? put(data) : 0;
  try {
    exports.fission_call(reqPtr, req.length, dataPtr, data.length);
  } finally {
    exports.fission_free(reqPtr, req.length);
    if (data.length) exports.fission_free(dataPtr, data.length);
  }
  const out = new Uint8Array(
    exports.memory.buffer,
    exports.fission_response_ptr(),
    exports.fission_response_len(),
  );
  const raw = decoder.decode(out);
  return { raw, response: parseExact(raw) };
}

// JSON.parse, except that an integer too large for a double (a 64-bit seed,
// an argument such as 0x8000000000000000) becomes its exact decimal string
// instead of a rounded number.
function parseExact(text) {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      out += c;
      if (c === "\\") out += text[++i];
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
      out += c;
    } else if (c === "-" || (c >= "0" && c <= "9")) {
      let j = i + 1;
      while (j < text.length && /[0-9.eE+-]/.test(text[j])) j++;
      const token = text.slice(i, j);
      const exactInteger = /^-?\d+$/.test(token) && !Number.isSafeInteger(Number(token));
      out += exactInteger ? `"${token}"` : token;
      i = j - 1;
    } else {
      out += c;
    }
  }
  return JSON.parse(out);
}

const ready = instantiate().catch((error) => {
  postMessage({ fatal: String(error?.message ?? error) });
  throw error;
});

onmessage = async ({ data: { id, request, data } }) => {
  await ready;
  const started = performance.now();
  let answer;
  try {
    answer = call(request, data ? new Uint8Array(data) : new Uint8Array());
  } catch (error) {
    // A trap (out of memory, a panic that aborts) leaves the instance
    // unusable; say so rather than answer from a broken module.
    const response = { status: "error", error: `the module trapped: ${error?.message ?? error}` };
    answer = { response, raw: JSON.stringify(response) };
    postMessage({ fatal: response.error });
  }
  postMessage({ id, ...answer, ms: performance.now() - started });
};
