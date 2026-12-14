# Break Fission

Fission claims more than readable C: `fission_cli verify` runs the machine
code and the decompiled function side by side in Fission's own emulator and
reports whether they agree. This page invites you to prove that claim wrong.

Find a function where Fission's C does not do what the machine code does, show
an input that tells them apart, and your name goes in the
[Hall of Fame](#hall-of-fame) below.

## What counts

From most to least wanted:

1. **A miss.** `verify` reported `equivalent` for a function, and you have an
   input on which the decompiled C and the machine code disagree: a different
   return value, a different call or call argument, or a different store
   outside the function's stack frame. This is the bug `verify` exists to
   catch.
2. **A false proof.** The `symbolic` tier reported `proven` (or
   `conditionally_proven` with assumptions that hold for your input), and an
   input makes the two trees it compared disagree.
3. **Wrong C.** The C differs from the machine code on an input you can show,
   and `verify` did not claim otherwise (it said `diverged`, `unsupported` or
   `inconclusive`, or was not run).
4. **A crash or a hang.** A panic, an abort, a hang or unbounded memory use on
   a well-formed, benign file.

## What does not count

- Readability: `goto`s, names, casts or layout. Unreadable C that computes the
  right thing is worth a normal issue, not a Hall of Fame entry.
- An honest "don't know": `unsupported`, `inconclusive`, `harness` or a
  timeout. Saying it could not check is the intended behaviour, not a miss.
- What the [verify documentation](CLI.md#verify-command) already lists as
  outside a tier: for example callee side effects (calls are stubbed on both
  sides) or 32-bit PE `__stdcall`.
- Security vulnerabilities, such as memory-safety bugs in a file parser.
  Report those privately as [SECURITY.md](https://github.com/fission-systems/Fission/blob/main/SECURITY.md)
  explains; they are credited here once fixed and disclosed.
- Anything built from malware, from cracked commercial software, or from a
  binary you may not share. See the
  [malware sample policy](MALWARE_SAMPLE_POLICY.md).

## How to submit

Open a **[Break Fission issue](https://github.com/fission-systems/Fission/issues/new?template=break_fission.yml)**
with:

- the Fission version (`fission_cli --version`);
- the binary: best as C source plus the exact compiler command (for example
  `gcc -O2 -c t.c`), otherwise a small binary attached as a zip, or its
  SHA-256 and a public download link;
- the function's address;
- the input that tells them apart, and the result of each side: what the
  machine code does (how you know: you ran it, traced it, or read it against
  the ISA manual) and what the decompiled C does (quote the lines that make
  the difference);
- for a miss or a false proof, the `verify` command and its JSON verdict.

One issue per root cause. A small, self-contained case is worth more than a
large binary.

## How it is judged

The maintainers reproduce every report with Fission's own tools: the emulator
(`fission_cli call`, `verify --tier ground-truth` with your input), the
architecture manual, and the raw hunks. The host's native execution is never
the judge. The first report of a root cause is credited. A later report of the
same root cause is a confirmation: thanked in the issue, not a second entry. A
report is credited when it is confirmed, whether or not the fix has landed.

## Rewards

- Your name, with a link of your choice, in the Hall of Fame below.
- Credit in the release notes of the version that fixes it.
- The Contributor role on the [Fission Systems Discord](https://discord.gg/grDMvFfDRx).

## Hall of Fame

| Who | What they found | Category | Fixed in |
| --- | --- | --- | --- |
| *Your name here* | | | |
