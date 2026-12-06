// node --test web/studio/functions.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { decompilable } from "./functions.js";

const entry = (fields) => ({ is_import: false, external_library: null, kind: null, ...fields });

test("a function with no kind (a Go symbol) is offered", () => {
  assert.ok(decompilable(entry({ name: "main.main" })));
});

test("code, the entry point and eh_frame starts are offered", () => {
  for (const kind of ["code", "entry", "eh_frame", "vtable"]) assert.ok(decompilable(entry({ kind })), kind);
});

test("imports, external entries, data and import stubs are not", () => {
  assert.ok(!decompilable(entry({ is_import: true })));
  assert.ok(!decompilable(entry({ external_library: "libc.so.6" })));
  for (const kind of ["import", "undefined_external", "data", "import_thunk", "plt_thunk", "delay_proxy"]) {
    assert.ok(!decompilable(entry({ kind })), kind);
  }
});
