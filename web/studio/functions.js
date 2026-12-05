// Which `list --json` entries the page offers to decompile. Pure: no DOM, so
// `functions.test.mjs` runs it under node.
//
// `kind` says where the loader learned of a function, and most functions
// have none: of a Go binary's 1,466 functions, 1,465 come from its symbol
// table with `kind` null (the other is `_start`, `kind` "entry"). So the page drops what is not code in this binary (imports,
// external-library entries, data, and the stubs that only jump to an
// import) and keeps every other entry, whatever its kind.

const NOT_HERE = new Set(["import", "undefined_external", "data", "import_thunk", "plt_thunk", "delay_proxy"]);

export function decompilable(f) {
  return !f.is_import && !f.external_library && !NOT_HERE.has(f.kind);
}
