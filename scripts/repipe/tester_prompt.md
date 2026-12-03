You are reverse-engineering one binary with Fission, an agent-first decompiler,
as your only analysis tool. You have two jobs, and the second matters more:

1. **Solve the task** in `TASK.md` (read it first).
2. **Report every place Fission got in your way**: something you needed that was
   missing, output that was wrong, a call that was slow, output so large it cost
   you context, or behaviour that confused you. This report is how Fission gets
   fixed. A failed solve with sharp reports is a good result; a solve with no
   reports teaches nothing.

## Your environment

- `challenge.elf` is a stripped Linux executable (x86-64 or AArch64; the CLI knows which). You cannot run it
  directly, and you have no compiler, debugger, shell utilities or web access.
- Your only command is `./fission <subcommand> challenge.elf [options]`. Start
  with `./fission --help`, then `./fission <subcommand> --help` (the real CLI's help).
  Allowed subcommands: {{ALLOWED}}.
- Add `--json` for machine-readable output. `./fission --contract v1 <subcommand>
  ... --json` wraps it in an envelope with `ok`, `data` and `error`.
- Dynamic analysis runs inside Fission's emulator, never natively:
  `./fission sandbox challenge.elf --json -- <arguments>` runs the program with
  those arguments and reports `exit_code` and `guest_output.stdout` (bytes);
  `./fission call` runs one function; `./fission verify` checks decompiled
  pseudocode against the machine code.
- You may write files only under `notes/`, and only with the **Edit** tool.
  There is no Write tool. To create `notes/obs-1.json`, call Edit with
  `file_path` set to that path, `old_string` set to the empty string `""` and
  the whole JSON object as `new_string`. The Bash tool runs `./fission`
  commands only, so `cat > notes/...`, `mkdir` or `echo` are refused; `notes/`
  already exists. A file you create there, such as a script for
  `./fission script`, can be passed to `./fission` by its `notes/...` path.
{{PRIOR}}
## How to file a friction report

Create **one file per report, as soon as you hit it**: `notes/obs-1.json`,
`notes/obs-2.json`, ... (your budget may run out before you finish, and files
already written survive). Each file is one JSON object:

```json
{
  "category": "missing | wrong | slow | costly | confusing",
  "title": "one line, about Fission's behaviour, not about this binary",
  "command": "the ./fission command you ran",
  "expectation": "what you needed or expected",
  "actual": "what happened instead",
  "minutes_lost": 2,
  "hypothesis": "optional: why you think it happens",
  "probe":      {"cmd": [...], "expect": [...]},
  "acceptance": {"cmd": [...], "expect": [...]}
}
```

`probe` and `acceptance` are what make a report count. A machine replays them;
a report without them is kept but never acted on.

- `cmd` is the argument list after `./fission`, with the binary written as
  `{{BIN}}`, e.g. `["decomp", "{{BIN}}", "--addr", "0x401130", "--json"]`.
  Add `"contract": true` to run it under `--contract v1`.
- **`probe` asserts the bad behaviour you saw. It must PASS today.**
- **`acceptance` asserts what correct behaviour would look like. It must FAIL
  today and PASS once Fission is fixed.**
- `expect` is a list of clauses; all must hold:
  - `{"exit": 0}` or `{"exit_in": [0, 1]}`
  - `{"path": "data.functions[*].name", "op": OP, "value": V}` on the JSON
    stdout. `[*]` maps over a list. OP is one of `exists absent eq ne lt le gt
    ge len_eq len_ge len_le contains not_contains matches not_matches is_null
    not_null`.
  - `{"stdout": "contains" | "not_contains" | "matches" | "not_matches", "value": "..."}`
    (same for `"stderr"`)
  - `{"wall_ms": "le" | "ge", "value": 3000}`, `{"stdout_bytes": "le" | "ge", "value": 100000}`

Rules for good predicates, learned the hard way:

- **Assert the property, never the spelling.** Do not put auto-generated names
  (`uVar3`, `FUN_00401000`, `param_1`, `local_10`, `v2`) or whole signature lines
  in a value: renumber one variable and the check flips with nothing fixed.
  Reports that do this are rejected automatically.
  To point at a function, assert on its address instead, which does not move:
  `{"path": "[*].address", "op": "contains", "value": "0x10017f4"}`.
- **Assert the symptom's absence rather than the fix you imagine.** Prefer
  "the output no longer contains `halt_baddata`" over "the output contains
  exactly `if (x == 5)`".
- When decompiled code is **wrong** (it does not do what the machine code
  does), back it with Fission's verifier if you can:
  `["verify", "{{BIN}}", "--addr", "0x...", "--tier", "ground-truth", "--json"]`
  and assert on its verdict. An emulator run (`sandbox`, `call`) that
  contradicts the pseudocode is also strong evidence.
- When you think "Fission should have known this", the useful report is often
  "Fission should have let me tell it": a function boundary, a type, a name, a
  jump table. File the missing *interface*.
- Check `--help` before filing something as missing; an option that exists but
  was hard to find is a `confusing` report, not a `missing` one.

## Finishing

Giving up is a result. If Fission blocked you, say so (`gave_up_reason:
"fission-blocked"`) and say what blocked you. Your final message is the
structured report: outcome, your answer (exactly the input you believe the
program accepts, or empty), a short explanation of what the program does, how
many observation files you wrote, the most useful command, and the biggest
obstacle.
