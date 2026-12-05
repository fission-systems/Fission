// Runs the fission-wasm module off the page's thread: `load` and `verify`
// take seconds, and the page should keep painting meanwhile.
//
// Messages in:  { id, request, data? }   (data: an ArrayBuffer, for `load`)
// Messages out: { id, response, raw, ms } | { log } | { ready, bytes } | { fatal }
import { createWasi } from "./wasi.js";

const MODULE_URL = new URL("./fission_wasm.wasm", import.meta.url);

const encoder = new TextEncoder();
const decoder = new TextDecoder();
let exports = null;

async function instantiate() {
  const wasi = createWasi({ onLog: (log) => postMessage({ log }) });
  const response = await fetch(MODULE_URL);
  if (!response.ok) throw new Error(`fetching ${MODULE_URL.pathname}: HTTP ${response.status}`);
  const bytes = await response.arrayBuffer();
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
