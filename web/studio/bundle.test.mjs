// node --test web/studio/bundle.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BUNDLE_FORMAT,
  BUNDLE_VERSION,
  checkBundle,
  decisionCount,
  makeBundle,
  patchCommands,
  patchedName,
  projectText,
  readProjectFile,
} from "./bundle.js";

const SHA = "a".repeat(64);
// What `db.export` returns as `text` (a `.fission.json` file).
const PROJECT_TEXT = `{
  "schema_version": 2,
  "binary_hash": "0f1e",
  "binary_path": "fixture.elf",
  "names": { "0x201470": "add_up" },
  "comments": {},
  "breakpoints": ["0x201475"],
  "watchpoints": []
}
`;
// What the `patches` op lists.
const PATCHES = [
  { index: 0, address: "0x201470", file_offset: "0x470", before: "83 e6 0f", after: "90 90 90" },
  { index: 1, address: "0x201480", file_offset: "0x480", before: "c3", after: "cc" },
];

test("a bundle carries the project and the bytes each patch wrote", () => {
  const bundle = makeBundle({ name: "fixture.elf", sha256: SHA, size: 3360, patches: PATCHES, projectText: PROJECT_TEXT });
  assert.equal(bundle.format, BUNDLE_FORMAT);
  assert.equal(bundle.version, BUNDLE_VERSION);
  assert.deepEqual(bundle.binary, { name: "fixture.elf", sha256: SHA, size: 3360 });
  assert.deepEqual(bundle.patches, [
    { address: "0x201470", bytes: "90 90 90" },
    { address: "0x201480", bytes: "cc" },
  ]);
  assert.equal(bundle.project.names["0x201470"], "add_up");
  assert.equal(decisionCount(bundle.project), 2);
});

test("a saved bundle reads back as itself", () => {
  const bundle = makeBundle({ name: "fixture.elf", sha256: SHA, size: 3360, patches: PATCHES, projectText: PROJECT_TEXT });
  const read = readProjectFile(JSON.stringify(bundle));
  assert.equal(read.kind, "bundle");
  assert.deepEqual(read.bundle, bundle);
  assert.deepEqual(JSON.parse(projectText(read.bundle)), JSON.parse(PROJECT_TEXT));
});

test("a .fission.json file is recognised and passed on as text", () => {
  const read = readProjectFile(PROJECT_TEXT);
  assert.equal(read.kind, "project");
  assert.equal(read.text, PROJECT_TEXT);
});

test("anything else is refused with a message key", () => {
  const refused = (text) => {
    try {
      readProjectFile(text);
    } catch (error) {
      return error.key;
    }
    return null;
  };
  assert.equal(refused("not json"), "import.not_json");
  assert.equal(refused('{"hello": 1}'), "import.unknown");
  const good = makeBundle({ name: "a", sha256: SHA, size: 1, patches: [], projectText: null });
  assert.equal(refused(JSON.stringify({ ...good, version: BUNDLE_VERSION + 1 })), "import.newer");
  assert.equal(refused(JSON.stringify({ ...good, binary: { sha256: "xyz" } })), "import.bad_bundle");
  assert.equal(refused(JSON.stringify({ ...good, patches: [{ address: "401000", bytes: "90" }] })), "import.bad_bundle");
  assert.equal(refused(JSON.stringify({ ...good, patches: [{ address: "0x1", bytes: "9" }] })), "import.bad_bundle");
  assert.equal(refused(JSON.stringify({ ...good, patches: "none" })), "import.bad_bundle");
});

test("an empty project has no decisions", () => {
  assert.equal(decisionCount(null), 0);
  assert.equal(decisionCount({ names: {}, comments: {}, breakpoints: [], watchpoints: [] }), 0);
  assert.equal(checkBundle(makeBundle({ name: "a", sha256: SHA, size: 1, patches: [], projectText: null })).project, null);
});

test("the command lines chain each patch onto the last one's output", () => {
  assert.deepEqual(patchCommands("app.exe", [{ address: "0x1", bytes: "90" }, { address: "0x2", bytes: "cc" }]), [
    'fission_cli patch app.exe --addr 0x1 --bytes "90" --output app.patch1.exe',
    'fission_cli patch app.patch1.exe --addr 0x2 --bytes "cc" --output app.patched.exe',
  ]);
  assert.deepEqual(patchCommands("my file", [{ address: "0x1", bytes: "90" }]), [
    "fission_cli patch 'my file' --addr 0x1 --bytes \"90\" --output 'my file.patched'",
  ]);
  assert.equal(patchedName("hello.elf"), "hello.patched.elf");
  assert.equal(patchedName("hello"), "hello.patched");
});
