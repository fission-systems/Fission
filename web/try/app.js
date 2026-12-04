// The try page: a file in, the function list, `decomp` and `verify` out.
// Every answer is the JSON the fission-wasm module returns, which is the
// payload `fission_cli <command> --json` prints for the same request.

const $ = (id) => document.getElementById(id);
const status = $("status");
const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });

let nextId = 1;
const waiting = new Map();
let moduleReady = false;
let fileName = "";
let selection = 0; // bumped on every pick, so a late answer for an old pick is dropped

worker.onmessage = ({ data }) => {
  if (data.log !== undefined) {
    $("log").textContent += data.log + "\n";
  } else if (data.ready) {
    moduleReady = true;
    $("sample").disabled = false;
    setStatus(`Fission module loaded (${(data.bytes / 1e6).toFixed(1)} MB). Drop a binary to start.`);
  } else if (data.fatal) {
    setStatus(`The module stopped: ${data.fatal}. Reload the page to start again.`, true);
  } else {
    waiting.get(data.id)?.(data);
    waiting.delete(data.id);
  }
};

// One request; resolves with { response, raw, ms }. `data` is transferred.
// Integers past 2^53 arrive as exact decimal strings (see worker.js).
function call(request, data) {
  const id = nextId++;
  return new Promise((resolve) => {
    waiting.set(id, resolve);
    worker.postMessage({ id, request, data }, data ? [data] : []);
  });
}

function setStatus(text, error = false) {
  status.textContent = text;
  status.classList.toggle("error", error);
}

const ms = (t) => (t >= 1000 ? `${(t / 1000).toFixed(1)} s` : `${Math.round(t)} ms`);

// ── Loading a binary ─────────────────────────────────────────────────────────

const MAX_BYTES = 64 * 1024 * 1024;

async function open(name, buffer) {
  if (!moduleReady) {
    setStatus("The Fission module is still loading; try again in a moment.");
    return;
  }
  if (buffer.byteLength > MAX_BYTES) {
    setStatus(`${name} is ${(buffer.byteLength / 1e6).toFixed(0)} MB. This demo takes files up to 64 MB.`, true);
    return;
  }
  selection++;
  fileName = name;
  $("workspace").hidden = true;
  setStatus(`Loading ${name} and finding its functions…`);
  const loaded = await call({ op: "load", name }, buffer);
  if (loaded.response.status !== "ok") {
    setStatus(`Fission could not load ${name}: ${loaded.response.error}`, true);
    return;
  }
  const info = loaded.response.result;
  const listed = await call({ op: "list" });
  const functions = (listed.response.result ?? []).filter(
    (f) => f.kind === "code" && !f.is_import && !f.external_library,
  );
  showFunctions(functions);
  const shape = [info.format, info.arch, info.bits && `${info.bits}-bit`].filter(Boolean).join(", ");
  setStatus(`${name}: ${shape}. ${functions.length} functions, found in ${ms(loaded.ms)}. Pick one.`);
  $("workspace").hidden = false;
  $("function-heading").textContent = "Pick a function";
  $("code").hidden = true;
  $("verify").hidden = true;
  $("decomp-time").textContent = "";
}

$("file").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (file) open(file.name, await file.arrayBuffer());
  event.target.value = "";
});

$("sample").addEventListener("click", async () => {
  const response = await fetch("sample.elf");
  if (!response.ok) {
    setStatus(`Could not fetch the sample: HTTP ${response.status}`, true);
    return;
  }
  open("ground_truth_fixture.elf", await response.arrayBuffer());
});

const drop = $("drop");
for (const type of ["dragenter", "dragover"]) {
  drop.addEventListener(type, (event) => {
    event.preventDefault();
    drop.classList.add("over");
  });
}
for (const type of ["dragleave", "drop"]) {
  drop.addEventListener(type, () => drop.classList.remove("over"));
}
drop.addEventListener("drop", async (event) => {
  event.preventDefault();
  const file = event.dataTransfer.files[0];
  if (file) open(file.name, await file.arrayBuffer());
});

// ── Function list ────────────────────────────────────────────────────────────

function showFunctions(functions) {
  const list = $("functions");
  list.replaceChildren();
  for (const f of functions) {
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.address = f.address;
    button.dataset.search = `${f.name} ${f.address}`.toLowerCase();
    const address = document.createElement("span");
    address.className = "addr";
    address.textContent = f.address;
    const name = document.createElement("span");
    name.className = "name";
    name.textContent = f.name;
    button.append(address, name);
    button.addEventListener("click", () => pick(f, button));
    const item = document.createElement("li");
    item.append(button);
    list.append(item);
  }
  $("function-count").textContent = String(functions.length);
  $("filter").value = "";
}

$("filter").addEventListener("input", (event) => {
  const query = event.target.value.trim().toLowerCase();
  for (const button of $("functions").querySelectorAll("button")) {
    button.parentElement.hidden = query !== "" && !button.dataset.search.includes(query);
  }
});

// ── decomp and verify for one function ───────────────────────────────────────

async function pick(f, button) {
  const mine = ++selection;
  for (const other of $("functions").querySelectorAll("button[aria-current]")) {
    other.removeAttribute("aria-current");
  }
  button.setAttribute("aria-current", "true");
  $("function-heading").textContent = `${f.name} at ${f.address}`;
  $("verify").hidden = true;
  $("code").hidden = false;
  $("code").textContent = "Decompiling…";
  $("decomp-time").textContent = "";

  const decomp = await call({ op: "decomp", address: f.address });
  if (mine !== selection) return;
  const row = decomp.response.result?.[0];
  $("code").textContent =
    decomp.response.status === "ok"
      ? (row?.code ?? JSON.stringify(decomp.response.result, null, 2))
      : `decomp failed: ${decomp.response.error}`;
  $("decomp-time").textContent = `decomp ${ms(decomp.ms)}`;

  setStatus(`Verifying ${f.name}: running the machine code and the decompiled code in the emulator…`);
  const verify = await call({ op: "verify", address: f.address });
  if (mine !== selection) return;
  $("decomp-time").textContent = `decomp ${ms(decomp.ms)} · verify ${ms(verify.ms)}`;
  setStatus(`${fileName}: ${f.name} decompiled and verified.`);
  showVerify(f, verify);
}

function showVerify(f, { response, raw }) {
  $("verify").hidden = false;
  $("command").textContent = `fission_cli verify ${shellWord(fileName)} --addr ${f.address} --json`;
  $("raw").textContent = response.status === "ok" ? prettyResult(raw) : raw;
  const verdict = $("verdict");
  const rows = $("tier-rows");
  rows.replaceChildren();
  if (response.status !== "ok") {
    verdict.className = "verdict unknown";
    verdict.replaceChildren("Unknown: verify did not run", sub(response.error));
    return;
  }
  const report = response.result;
  const tiers = report.tiers ?? {};

  // The headline is the ground-truth tier: the emulator running the machine
  // code against the decompiled code on many inputs.
  const gt = tiers.ground_truth;
  if (!gt) {
    verdict.className = "verdict unknown";
    verdict.replaceChildren("Unknown: the ground-truth tier did not run");
  } else if (gt.category === "equivalent") {
    const d = gt.denominators ?? {};
    verdict.className = "verdict equivalent";
    verdict.replaceChildren(
      `Equivalent on ${gt.checked} of ${d.planned_runs ?? "?"} runs`,
      sub(
        `The decompiled code returned what the machine code returned on all ${gt.checked} checked runs. ` +
          "This is evidence from those runs, not a proof." +
          (d.planned_runs > gt.checked ? ` ${d.planned_runs - gt.checked} runs could not be checked (see below).` : ""),
      ),
    );
  } else if (gt.category === "diverged" || gt.category === "suspect") {
    const first = gt.counterexamples?.[0];
    verdict.className = "verdict diverged";
    verdict.replaceChildren(
      gt.category === "diverged" ? "Diverged" : "Suspect: a call argument differs",
      sub(
        first
          ? `Run ${first.run}, arguments ${JSON.stringify(first.args)}: the machine code gave ${show(first.emulator_result)}, ` +
              `the decompiled code gave ${show(first.hir_result)}. ${first.detail ?? ""}`
          : gt.reason || gt.detail,
      ),
    );
  } else {
    verdict.className = "verdict unknown";
    verdict.replaceChildren(`Unknown (${gt.category})`, sub(gt.reason || gt.detail));
  }

  const names = {
    ground_truth: "Ground truth (emulator)",
    symbolic: "Symbolic (solver)",
    concrete: "Concrete (IR interpreter)",
  };
  for (const [key, tier] of Object.entries(tiers)) {
    const tr = document.createElement("tr");
    const th = document.createElement("th");
    th.textContent = names[key] ?? key;
    const td = document.createElement("td");
    td.append(tierSummary(key, tier));
    tr.append(th, td);
    rows.append(tr);
  }
}

function tierSummary(key, tier) {
  const box = document.createElement("div");
  const head = document.createElement("div");
  const category = document.createElement("strong");
  category.textContent = tier.category;
  head.append(category, " — ", tier.detail ?? "");
  box.append(head);
  const lines = [];
  if (key === "ground_truth" && tier.denominators) {
    const d = tier.denominators;
    lines.push(
      `${d.checked_runs} checked of ${d.planned_runs} planned; ${d.agreed_runs} agreed, ${d.diverged_runs} diverged. ` +
        `${d.native_admissible_runs} of the agreeing runs touched only mapped memory, ${d.synthetic_model_runs} used modelled memory or call stubs.`,
    );
  }
  if (key === "symbolic" && tier.assurance) {
    lines.push(`Assurance: ${tier.assurance.band}.`);
  }
  for (const effect of tier.unresolved_effects ?? []) lines.push(`Not modelled (${effect.kind}): ${effect.description}`);
  for (const assumption of tier.assumptions ?? []) lines.push(`Assumes (${assumption.kind}): ${assumption.description}`);
  for (const line of lines) {
    const p = document.createElement("div");
    p.className = "note";
    p.textContent = line;
    box.append(p);
  }
  return box;
}

function sub(text) {
  const span = document.createElement("span");
  span.className = "sub";
  span.textContent = text ?? "";
  return span;
}

const show = (value) => (value === null || value === undefined ? "no value" : String(value));

function shellWord(word) {
  return /^[\w.\/-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`;
}

// The `result` of a raw answer, indented. Re-indents the module's own text
// instead of re-serialising a parsed object: the seed is a 64-bit integer,
// and JSON.parse would round it.
function prettyResult(raw) {
  const prefix = '{"status":"ok","result":';
  const text = raw.startsWith(prefix) && raw.endsWith("}") ? raw.slice(prefix.length, -1) : raw;
  let out = "";
  let depth = 0;
  let inString = false;
  const newline = () => "\n" + "  ".repeat(depth);
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      out += c;
      if (c === "\\") out += text[++i];
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
      out += c;
    } else if (c === "{" || c === "[") {
      const empty = text[i + 1] === (c === "{" ? "}" : "]");
      if (empty) {
        out += c + text[++i];
      } else {
        depth++;
        out += c + newline();
      }
    } else if (c === "}" || c === "]") {
      depth--;
      out += newline() + c;
    } else if (c === ",") {
      out += "," + newline();
    } else if (c === ":") {
      out += ": ";
    } else {
      out += c;
    }
  }
  return out;
}
