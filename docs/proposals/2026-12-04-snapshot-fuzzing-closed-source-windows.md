# Snapshot fuzzing a closed-source Windows parser

- **Status:** prototype (this note + `crates/fission-fuzz/src/winsnap.rs`,
  `tools/winsnap/snapimg.c`). Not on the CLI yet.
- **Date:** 2026-12-04
- **Question:** how do we fuzz a parser that is reachable only through a GUI
  application, without the GUI and without its initialisation on every run?
- **Target (evaluation only):** a 32-bit Windows document viewer's legacy
  image-import filters, 1990s `*.FLT` DLLs that call into a 1990s graphics
  runtime DLL. Product names are redacted here on purpose.

Every number is labelled **MEASURED** (command given) or **ESTIMATED** /
**NOT MEASURED**. Nothing was downloaded: every external tool in §2 is assessed
from its public documentation only.

## 1. The idea

Capture the process once, just before the parser runs. Restore that state for
each input and change only the input bytes. The GUI, the loader, the viewer's
start-up and the anti-exploit hooks it loads are all skipped on every
iteration; the parser's own code runs from the state a real run left it in.

## 2. Approach (a): external snapshot fuzzers

**WTF** (`0vercl0k/wtf`). A whole-VM snapshot: a kernel crash dump plus CPU
state taken with a kernel debugger, restored in a backend: `bochscpu`
(software CPU emulator, the debugging backend), WHV (Windows Hypervisor
Platform) or KVM (fastest, Linux host). Sources: its
[README](https://github.com/0vercl0k/wtf) and the
[ret2 write-up](https://blog.ret2.io/2021/07/21/wtf-snapshot-fuzzing/).

What it needs here (from those sources and the VM, **not tried**):

| Requirement | State on the shared Azure VM (D2s_v4, Server 2022) |
|---|---|
| A guest that can be broken into with a kernel debugger (`bcdedit /debug`, WinDbg KD, `.dump /f`), and a script to turn the dump into register state | Not set up. The viewer would have to run in a *guest* of this VM, not on the VM itself |
| A hypervisor to host that guest, for the WHV backend | **MEASURED** (`Get-CimInstance`, `systeminfo`): the VM reports a hypervisor present, `VirtualizationFirmwareEnabled=True`, SLAT `True`, 2 vCPUs, 8 GB. Whether the *Hyper-V* or *Windows Hypervisor Platform* optional feature is installed was **not determined** (the query failed). Enabling either is a download-free but reboot-needing change that needs the owner's OK |
| Nested virtualisation | Azure documents it for the Dsv3/Dsv4 families. **NOT MEASURED** that this VM can start a nested guest |
| A 64-bit kernel dump of the whole guest | The viewer is 32-bit under WoW64, so the snapshot contains the 64-bit kernel, `wow64cpu` and the whole OS; ~GBs per snapshot (**ESTIMATED** from the 8 GB guest) |
| Download of WTF and `bochscpu` | **Asks the owner first** (not done) |

Strengths: the real kernel, the real `ntdll`/GDI, SEH and exceptions as
Windows does them; a crash is a native crash. Weaknesses: the infrastructure
above; the harness is C++ (`wtf` fuzzer modules); speed is **NOT MEASURED**
here, and WTF's own documentation says the `bochscpu` backend is the slow one.

**kAFL / Nyx.** Needs KVM with Intel PT on bare metal or at least a nested KVM
host with PT passthrough: not available on an Azure Dsv4. Ruled out by the
hardware, **not tested**.

**Jackalope / TinyInst persistent.** Runs the target natively with
instrumentation, looping over one function. It does not restore memory
between iterations, so a heap that a bug corrupts stays corrupted; and
TinyInst must instrument the target while an anti-exploit module in the same
process stalls on software breakpoints. Hardware breakpoints do not
instrument a hot loop. Not tried.

## 3. Approach (b): in-house, in Fission's emulator

`tools/winsnap/snapimg.c` runs **on Windows** and records the process just
before the parse: every committed readable page with its protection, the
modules (name, base, path), the call that would have been made, and the
`GlobalLock` pointer of any moveable-memory handle that predates the
snapshot. `fission-fuzz`'s `winsnap` module turns that into an emulator
state and executes the lifted P-code.

What runs, and what is modelled:

- **Runs as in the real process:** the filter and the runtime DLL, from the
  pages the process had. Relocations, initialised globals, the TEB and the SEH
  chain are what the process had.
- **Modelled (`SnapOs`):** every import of a *system* DLL from those two
  modules is rewritten to a trampoline. 40 kernel32/user32/gdi32 APIs have
  models; everything else stops the run (`EmulatorStop`, never "returns 0").
  Files: the fuzz input, plus read-only sibling files (the filter's INI and the
  next filter in its chain). String resources are read from the module's own
  `RT_STRING` data.
- **Page heap:** each allocation sits at the end of its own pages with an
  unmapped page after it; `Free` unmaps. An out-of-bounds write or a use after
  free faults the moment it happens. A native run faults later, at the next heap
  metadata touch, so the two can disagree about *where*, not *whether*.
- **Not modelled:** exceptions (a fault ends the run: first-chance semantics),
  threads, the WoW64/ntdll boundary, dynamic loading of a DLL that is not in
  the snapshot (§5).

### Fidelity: 80 inputs, native against emulated

`MEASURED`. Inputs: five seed files, their truncations (0/3/8/16/32/48/64
bytes), 40 random 1–4 byte mutations and five random buffers. Native: the
existing harness that calls the filter on the Windows VM (8 s timeout per
input). Emulated: `winsnap replay` from one snapshot.

| Native result | Emulated result | Inputs |
|---|---|---|
| access violation | memory fault at the **same PC** | 45 |
| hang (timeout) | instruction budget spent | 11 |
| returns, `rc = N` | returns the **same** `rc` | 11 |
| returns, `rc = N` | returns a different `rc` | 1 |
| returns, `rc = N` | **stop**: next filter in the chain is not loadable (§5) | 6 |
| hang | **stop**: the same | 6 |

61 of 80 agree on the outcome class and 60 on the exact value. 12 are an
explicit "the emulator cannot continue here"; none is a confident wrong
answer except the one differing return code. The faulting PC was compared
natively for one crash input only (under a debugger); the other 44 were
compared by "native crashed / emulator faulted at the same PC".

The write address differs (native `0x068ac015`, emulated `0x60111021`): both
are unmapped wild writes whose value depends on the heap layout. The
emulated one is a fault because the page heap leaves no neighbour to absorb it.

A **mismatch is a finding about the model**, and it has paid: the first run
returned a different value for 13 of 80 inputs, which led to three model
errors (a hard-coded module path, no sibling files, empty string resources),
all fixed. The remaining 12 are the next filter in the chain.

### Throughput

`MEASURED` on the shared dev Mac (14 cores, **load average 14–72 from other
sessions during the runs**, so these are floors), `quick-release` build, one
core:

| Case | Guest instructions / exec | Execs/s |
|---|---|---|
| `winsnap bench`, one input, replayed 10,000× (restore + run + classify), crash path | 5,220 | 1,190 – 1,200 (one run 780) |
| same, load average ≈ 47–72 | 4,635 | 1,390 – 1,500 |
| `winsnap fuzz`: havoc mutation, edge coverage, corpus, 30,000 execs, 3 seeds | 3,000–9,000 (varies by input) | 525 |

Compared with the existing ELF harness (RFC `2026-12-04-fission-fuzz.md`
§12): 255,000 execs/s on an 8-instruction function; **~92 ns per guest
instruction on a long loop**. Here a run is ~5,000 instructions, so
~1,200 execs/s ≈ 6 M guest instructions/s — the same per-instruction cost
within the load noise, not a slow restore. The 15 MB image restores
copy-on-write; a no-change restore is under 1 µs (**MEASURED**, `bench`'s
`restore_only_us`), and the cost after a run is the pages it dirtied.

### Where it found something

With the five seed files and 50,000 total executions (two runs, seeds 1 and
3) coverage reached 974–986 edges, and the only crash was the known one.
Every valid CGM file reaches that crash first, so a plain run cannot explore
past it: the next step for finding *new* bugs is patching or skipping that
write in the snapshot, which a snapshot makes trivial and a native harness
does not.

Natively, **truncating a seed to 3, 8 or 16 bytes makes the filter spin**
(one process was stopped after 274 CPU-seconds). The emulator reaches the
budget on the same inputs: 723 timeouts in the 30,000-exec run.

## 4. Recommendation

**Build (b); keep (a) as the escalation, and confirm every finding natively.**

| | (a) WTF | (b) in-house | Winner |
|---|---|---|---|
| Fidelity of a crash | native | modelled; 61/80 outcomes agree, rest stop or differ | (a) |
| Cost to first useful run | VM-in-VM, kernel debugger, bdump, downloads, reboots: not started | one Windows-side tool + this module: **one afternoon**, after the design | (b) |
| Dependencies | WTF, `bochscpu`, a hypervisor feature | none new | (b) |
| Throughput | not measured | ~1.2k execs/s at 5k instructions | unknown |
| Bug classes seen | what the OS notices | what the page heap sees: OOB write, use after free, within the first fault | (b) for heap bugs |
| Coverage-guided, minimise, corpus | needs a harness | reuses `fission-fuzz` | (b) |
| Targets with a large API surface (a full GUI, COM, threads) | works | each API must be modelled | (a) |

For a parser like these filters (a few dozen kernel32 calls, no threads),
(b) is cheaper and gives page-heap-grade detection. Escalate to (a) when the
parser needs a surface that is too large to model, or when a finding needs
the exact native fault. Both can start from the same capture moment.

## 5. Gaps found in Fission (each its own change)

1. **No Windows memory/file API family in the emulator's Windows HLE.**
   `LocalAlloc`, `GlobalAlloc`, `Global/LocalLock`, `OpenFile`, `_lread`,
   `_llseek`, `GetPrivateProfile*`, `LoadStringA`, `wsprintfA` and `MulDiv`
   have no handler (**MEASURED** by `grep` over `fission-emulator/src`: no match
   for `"LocalAlloc"`, `"GlobalAlloc"` or `"OpenFile"`). An unhandled API
   returns 0 and the stack pops `win32_stdcall_pop_bytes(name)`, which is 0 for
   an unlisted name, so a stdcall call with arguments leaves the stack
   skewed (by reading `hle.rs` / `calling_convention.rs`; not reproduced on
   its own).
2. **No dynamic mapping of a PE into a restored process. DONE** (`src/winpe.rs`,
   `SnapOs::load_library`). The filter loads the next filter in its chain with
   `LoadLibrary` + `GetProcAddress`; 12 of the 80 inputs stopped there. A PE
   among the files the process can see (`WinSnapOptions::files`, `--files`)
   is now mapped when the target asks for it: sections at their RVAs, base
   relocations for the address it lands at (its link base if that range is
   free, else the next free hole), imports bound to a snapshot target module's
   or another mapped DLL's real exports (a system DLL's to a trampoline into
   the OS model), exports found by name or ordinal with forwarders followed,
   page protections from the section flags, and `DllMain(DLL_PROCESS_ATTACH)`
   called before `LoadLibrary` returns. A file that exists but cannot be mapped
   (PE32+, a TLS directory, an unknown relocation type, an import its DLL does
   not export) stops the run with the reason; a name that is not a file, not
   in the snapshot and not a system DLL fails the load with
   `ERROR_MOD_NOT_FOUND`, as on a machine without the file. Tested on
   fixtures built from source (`crates/fission-fuzz/testdata/src/winsnap_*.c`),
   not on the proprietary chain: **the 12/80 figure was not re-measured**
   (the snapshot and filter files of the original run were no longer
   available to this change), so what the loader does to that count is
   unmeasured. Not modelled: thread-local storage, delay-load descriptors
   beyond what the image's own helper does, `FreeLibrary` unmapping, a
   `DllMain` that returns FALSE unmapping the image, `LoadLibrary` search
   order beyond "beside the anchor", ASLR of the mapped base.
3. **`Emulator::new` needs a `LoadedBinary` and patches that binary's import
   table** even when the memory comes from a snapshot; `winsnap` has to put
   the original slot values back afterwards. A constructor that takes a
   language and a memory image would remove the workaround.
4. **`fission-fuzz` is ELF/Linux only** (`Harness::build` refuses PE).
   `winsnap` is a parallel harness, not a mode of `fission_cli fuzz`.
5. **No minidump reader. DONE** (`src/minidump.rs`, `winsnap --minidump`).
   A user-mode minidump (`cdb` `.dump /ma`, `procdump -ma`,
   `MiniDumpWriteDump` with full memory) becomes the same `SnapImage` the
   `FSNP` file does: memory with page protections (`MemoryInfoList`; without
   it module images are executable and the rest read-write), module list, the
   chosen thread's TEB, `EIP`, and the dwords above the return address at
   `ESP` as the stdcall arguments. Only x86 contexts: a 32-bit process dumped
   by a 64-bit tool (a WOW64 dump) is refused by name. Only `ESP` and `EIP`
   are restored (the call model is "enter this function with these stack
   arguments"), so a function taking `this` in `ECX`, or a dump taken in the
   middle of a function, is out of scope. Checked against fixtures only: the
   dump is written by a test-side writer that follows `minidumpapiset.h`, and
   its container offsets were compared with a real Crashpad dump; **no dump
   written by `cdb` or `MiniDumpWriteDump` on Windows has been read yet**, so
   the x86 `CONTEXT` offsets and a real `MemoryInfoList` are unverified
   against a Windows producer. The hardware-breakpoint capture under an
   anti-exploit module is not addressed.
6. **Windows faults are not delivered to the guest** (`delivers_fault_signals`
   is false outside Linux), so SEH `__try/__except` never runs in the
   emulator. Right for fuzzing (first-chance), wrong for a guest that relies
   on it.

## 6. Limits of this prototype

- One target, one filter chain, one snapshot; the snapshot is ASLR-specific
  (the capture tool is re-run to get another).
- The fidelity table covers 80 inputs of one file format; "agree" is outcome
  class + return code, not memory state.
- A test that fails without its fix exists for none of the model handlers
  (the format parser has three mechanical tests); the evidence for the model
  is the differential above, not unit tests.
- No external tool in §2 was installed or run.
- The throughput numbers were taken on a loaded shared machine.

## 7. Reproduce

```text
# Windows (x86 developer prompt): the capture
cl /nologo /O1 tools\winsnap\snapimg.c /link /out:snapimg.exe psapi.lib
cd <dir with the filter and its runtime DLL>
snapimg.exe FILTER.FLT C:\any\path.ext out.snap

# Fission (the filter file is only needed to tell the emulator the language)
cargo build --profile quick-release -p fission-fuzz --examples
target/quick-release/examples/winsnap replay --snapshot out.snap --anchor FILTER.FLT \
  --module RUNTIME.DLL --files siblings/ --input sample.ext
target/quick-release/examples/winsnap bench  ... --execs 10000
# ... or from a user-mode minidump taken at the entry of the parser
# (cdb x86: `bp FILTER!<parser entry>; g; .dump /ma /u C:\snap\app.dmp`):
target/quick-release/examples/winsnap replay --minidump app.dmp --filespec 0x<addr of the path> \
  --anchor FILTER.FLT --module RUNTIME.DLL --files siblings/ --input sample.ext
target/quick-release/examples/winsnap fuzz   ... --seeds seeds/ --out out/ --execs 30000
```

`FISSION_WINSNAP_TRACE=1` prints every modelled API call with its first six
stack arguments.
