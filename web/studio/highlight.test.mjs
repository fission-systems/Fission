// node --test web/studio/highlight.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { tokenize } from "./highlight.js";

const kinds = (line) => tokenize(line).filter((t) => t.kind).map((t) => [t.kind, t.text]);

test("joining the tokens gives the line back", () => {
  for (const line of [
    'unsigned long long sum_bytes(uchar * param_1, uint param_2)',
    '    rax += (uint)(unsigned long long)*(uchar *)(param_1 + rdx);',
    '    puts("a \\"quoted\\" word"); // done',
    "    x = 'a' + 0x1fUL /* mask */ - 1.5e3;",
    '    s = "unterminated',
  ]) {
    assert.equal(tokenize(line).map((t) => t.text).join(""), line);
  }
});

test("types, keywords, calls and numbers are told apart", () => {
  assert.deepEqual(kinds("    if (rsi) { return foo(0x10, 3); }"), [
    ["kw", "if"],
    ["kw", "return"],
    ["fn", "foo"],
    ["num", "0x10"],
    ["num", "3"],
  ]);
  assert.deepEqual(kinds("uint32_t f(undefined8 a)"), [
    ["type", "uint32_t"],
    ["fn", "f"],
    ["type", "undefined8"],
  ]);
});

test("strings and comments keep what is inside them", () => {
  assert.deepEqual(kinds('x = "if (1) // no"; // if'), [
    ["str", '"if (1) // no"'],
    ["com", "// if"],
  ]);
  assert.deepEqual(kinds("a /* while */ b"), [["com", "/* while */"]]);
});

test("a name that only contains a number is not split", () => {
  assert.deepEqual(kinds("param_1 = rax2;"), []);
});
