// The Studio project bundle: the analysis project plus the patches, for one
// binary. Pure: no DOM, so `bundle.test.mjs` runs it under node.
//
// The analysis project is `fission_cli db`'s `.fission.json`, unchanged and
// bound to the binary as loaded (before any patch); its schema holds no
// patches. A bundle carries both, and names the original file by SHA-256:
//
//   {
//     "format": "fission-studio-project",
//     "version": 1,
//     "binary": { "name": "app.exe", "sha256": "<64 hex>", "size": 12345 },
//     "patches": [ { "address": "0x401000", "bytes": "31 c0 c3" } ],
//     "project": { ...the .fission.json object... } | null
//   }
//
// Patches are listed in the order they were made; restoring makes them
// again, in that order, with the `patch` op (so with fission_cli patch's
// checks). `bytes` are the bytes written: a NOP patch is recorded as the
// NOP bytes it wrote.

export const BUNDLE_FORMAT = "fission-studio-project";
export const BUNDLE_VERSION = 1;

const SHA256 = /^[0-9a-f]{64}$/;
const ADDRESS = /^0x[0-9a-f]+$/i;
const HEX_BYTES = /^[0-9a-f]{2}( [0-9a-f]{2})*$/i;

// `patches`: the `patches` op's list (`address`, `after`, ...);
// `projectText`: the `db.export` text, or null.
export function makeBundle({ name, sha256, size, patches, projectText }) {
  return {
    format: BUNDLE_FORMAT,
    version: BUNDLE_VERSION,
    binary: { name, sha256, size },
    patches: patches.map((p) => ({ address: p.address, bytes: p.after })),
    project: projectText ? JSON.parse(projectText) : null,
  };
}


export function decisionCount(project) {
  if (!project) return 0;
  return (
    Object.keys(project.names ?? {}).length +
    Object.keys(project.signatures ?? {}).length +
    Object.keys(project.comments ?? {}).length +
    (project.breakpoints ?? []).length +
    (project.watchpoints ?? []).length
  );
}

// Read a file the page was given: a Studio bundle or a `.fission.json`
// project. Returns { kind: "bundle", bundle } or { kind: "project", text },
// or throws an Error whose `key` is an i18n message key.
export function readProjectFile(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw keyed("import.not_json");
  }
  if (value && typeof value === "object" && value.format === BUNDLE_FORMAT) {
    return { kind: "bundle", bundle: checkBundle(value) };
  }
  if (value && typeof value === "object" && "schema_version" in value && "binary_hash" in value) {
    // Checked by the module, with the checks fission_cli reads a project with.
    return { kind: "project", text };
  }
  throw keyed("import.unknown");
}

export function checkBundle(value) {
  if (value.format !== BUNDLE_FORMAT) throw keyed("import.unknown");
  if (!Number.isInteger(value.version) || value.version < 1) throw keyed("import.bad_bundle");
  if (value.version > BUNDLE_VERSION) throw keyed("import.newer", { version: value.version });
  const binary = value.binary;
  if (!binary || typeof binary.sha256 !== "string" || !SHA256.test(binary.sha256)) throw keyed("import.bad_bundle");
  if (!Array.isArray(value.patches)) throw keyed("import.bad_bundle");
  for (const p of value.patches) {
    if (!p || typeof p.address !== "string" || !ADDRESS.test(p.address)) throw keyed("import.bad_bundle");
    if (typeof p.bytes !== "string" || !HEX_BYTES.test(p.bytes)) throw keyed("import.bad_bundle");
  }
  if (value.project !== null && value.project !== undefined && typeof value.project !== "object") {
    throw keyed("import.bad_bundle");
  }
  return {
    format: BUNDLE_FORMAT,
    version: value.version,
    binary: { name: String(binary.name ?? ""), sha256: binary.sha256, size: Number(binary.size ?? 0) },
    patches: value.patches.map((p) => ({ address: p.address, bytes: p.bytes })),
    project: value.project ?? null,
  };
}

// The project of a bundle as the text `db.import` takes.
export const projectText = (bundle) => (bundle.project ? JSON.stringify(bundle.project, null, 2) + "\n" : null);

// The `fission_cli patch` commands that make the same patches, one per
// patch, each reading the previous one's output.
export function patchCommands(name, patches) {
  const quote = (word) => (/^[\w.\/-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`);
  const dot = name.lastIndexOf(".");
  const stem = dot > 0 ? name.slice(0, dot) : name;
  const ext = dot > 0 ? name.slice(dot) : "";
  let input = name;
  return patches.map((p, i) => {
    const output = i === patches.length - 1 ? `${stem}.patched${ext}` : `${stem}.patch${i + 1}${ext}`;
    const line = `fission_cli patch ${quote(input)} --addr ${p.address} --bytes "${p.bytes}" --output ${quote(output)}`;
    input = output;
    return line;
  });
}

// The name the patched file is downloaded as.
export function patchedName(name) {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? `${name.slice(0, dot)}.patched${name.slice(dot)}` : `${name}.patched`;
}

function keyed(key, params = {}) {
  const error = new Error(key);
  error.key = key;
  error.params = params;
  return error;
}
