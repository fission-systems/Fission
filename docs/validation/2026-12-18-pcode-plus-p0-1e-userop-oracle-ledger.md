# P-code+ P0-1E: independent oracle ledger for userops (x86-64)

Status: mechanism landed in `tests/native_differential`; numbers below are
**measured on one host and seed** and say nothing about other ISAs. Evidence
for AArch64 is not collected here (no AArch64 host in this run).

## Question

P0-1C counted "independently verified: 0". Which userops has an oracle that
does not read SLEIGH actually checked? The oracle is the host CPU
(`tests/native_differential`, ADR 0017): a case runs the same bytes on the
processor and through Fission's lift and interpreter and compares registers,
flags, vector registers and the scratch buffer, with the manual's undefined
results masked per instruction.

A compared case that merely *contains* a `CALLOTHER` is not evidence for it:
the answer may feed nothing that is compared. So a case counts for userop `U`
only if both hold:

1. the baseline run agrees with the CPU, and
2. the same run with `U` answered by **zero** (`out = out ^ out`; the value the
   emulator used to invent for an unmodeled userop) no longer agrees.

(2) is the sensitivity control (`userop_evidence.rs`): the answer was observed
by the comparison and was right on that state.

## Result (x86-64, `Intel Xeon @ 2.30GHz`, seed `0x5eedf15510a00001`, default case counts)

218 userop names are reached by cases the harness compared or tried to
compare. The run is deterministic: two runs produced a byte-identical ledger
(about 11 s).

| Class | Userops | Meaning |
|---|---:|---|
| A. witnessed | 100 | Agreed with the CPU and the zero answer differs in at least one state. The only class that is evidence. |
| B. reached only unanswered | 107 | Cases reached them, but the emulator has no handler (typed `UnansweredUserop`, was a silent zero). A real concrete gap, not a pass. |
| C. no output | 4 | `LOCK`, `UNLOCK`, `XACQUIRE`, `XRELEASE`: no value, so a state diff cannot witness them. Not checked. |
| E. agreed, not discriminating | 7 | Agreed, but the zero answer also agreed in every such state, so these cases say nothing about the answer. Not counted. |

3 of the A names were also unanswered in other cases (`mpsadbw`, `pmulhuw`, `psignw`): one
encoding form is checked, another has no handler.

Class A is a count of **userop names whose answer was checked on random states
for this host's cases**, not a proof for all inputs and not a count of P0-1C
table rows. A witnessing state is one random state; the per-userop counts
(compared / agreed / witnessed) are in the appendix and must be read with the
masks in `target_x86_64.rs`.

### Class E
`vpcmpeqd_avx`, `vpslldq_avx`, `vpsllq_avx`, `vpsllw_avx`, `vpsrld_avx`, `vpsrlq_avx`, `vpsrlw_avx`

### Class B (no handler)
`blendvpd`, `blendvps`, `maskmovdqu`, `pblendvb`, `pcmpestri`, `pcmpestrm`, `pcmpistri`, `pcmpistrm`, `psubsb`, `sha1msg1_sha`, `sha1msg2_sha`, `sha1nexte_sha`, `sha1rnds4_sha`, `sha256msg2_sha`, `vaddsubpd_avx`, `vaesdec_vaes`, `vaesdeclast_vaes`, `vblendmps_avx512vl`, `vblendps_avx`, `vblendvpd_avx`, `vblendvps_avx`, `vcmppd_avx`, `vcmpps_avx`, `vcmpsd_avx`, `vcmpss_avx`, `vcomisd_avx512f`, `vcvtdq2pd_avx`, `vcvtdq2ps_avx`, `vcvtpd2dq_avx`, `vcvtpd2ps_avx`, `vcvtps2dq_avx`, `vcvtps2pd_avx`, `vcvtps2ph_f16c`, `vcvtsd2usi_avx512f`, `vcvtsi2sd_avx512f`, `vcvtsi2sh_avx512fp16`, `vcvtss2usi_avx512f`, `vcvttph2dq_avx512fp16`, `vcvttsd2si_avx512f`, `vcvttsh2si_avx512fp16`, `vcvttss2si_avx512f`, `vcvttss2usi_avx512f`, `vdppd_avx`, `vextractps_avx`, `vgatherdps`, `vgf2p8affineinvqb_avx`, `vgf2p8affineqb_avx`, `vhaddps_avx`, `vhsubpd_avx`, `vinsertps_avx`, `vmaskmovps_avx`, `vmaxpd_avx`, `vmaxps_avx`, `vmaxsd_avx`, `vmaxsh_avx512fp16`, `vmaxss_avx`, `vminpd_avx`, `vminps_avx`, `vmovdqu32_avx512vl`, `vmovhlps_avx`, `vmovhpd_avx`, `vmovhpd_avx512f`, `vmovhps_avx`, `vmovhps_avx512f`, `vmovlhps_avx`, `vmovlpd_avx`, `vmovlpd_avx512f`, `vmovlps_avx`, `vmovlps_avx512f`, `vmovmskpd_avx`, `vmovmskps_avx`, `vmovntdq_avx`, `vmovntdqa_avx`, `vmovntpd_avx`, `vmovntpd_avx512vl`, `vmovntps_avx`, `vmovntps_avx512vl`, `vmovshdup_avx`, `vmovsldup_avx`, `vmpsadbw_avx`, `vpaddq_avx`, `vpalignr_avx`, `vpcmpestri_avx`, `vpcmpestrm_avx`, `vpcmpistrm_avx`, `vpermilpd_avx`, `vpermilps_avx`, `vpgatherdd`, `vphsubd_avx`, `vpinsrb_avx`, `vpinsrw_avx`, `vpmaskmovd_avx2`, `vpmullw_avx`, `vpmuludq_avx`, `vpsubb_avx`, `vpsubw_avx`, `vrcpps_avx`, `vrcpss_avx`, `vroundpd_avx`, `vroundps_avx`, `vroundsd_avx`, `vrsqrtps_avx`, `vrsqrtss_avx`, `vsqrtps_avx`, `vunpckhps_avx`, `vunpcklpd_avx`, `vunpcklps_avx`

### Class A (witnessed)
`aesdec`, `aesimc`, `aeskeygenassist`, `blendpd`, `blendps`, `divpd`, `divps`, `dppd`, `dpps`, `extractps`, `insertps`, `maxpd`, `maxps`, `minpd`, `minps`, `movmskpd`, `movmskps`, `mpsadbw`, `pabsb`, `pabsd`, `packssdw`, `packsswb`, `packusdw`, `paddsb`, `paddusw`, `pblendw`, `phaddd`, `phaddsw`, `phaddw`, `phminposuw`, `phsubd`, `phsubsw`, `phsubw`, `pmaddubsw`, `pmaddwd`, `pmovsxbd`, `pmovsxbq`, `pmovsxbw`, `pmovsxdq`, `pmovsxwd`, `pmovsxwq`, `pmovzxbd`, `pmovzxbq`, `pmovzxbw`, `pmovzxdq`, `pmovzxwd`, `pmovzxwq`, `pmuldq`, `pmulhrsw`, `pmulhuw`, `pmulhw`, `pmulld`, `psadbw`, `pshufb`, `pshufhw`, `pshuflw`, `psignb`, `psignd`, `psignw`, `psllw`, `psraw`, `psubsw`, `psubusb`, `roundpd`, `roundps`, `roundsd`, `roundss`, `sqrtpd`, `sqrtps`, `vdivpd_avx`, `vpackssdw_avx`, `vpackuswb_avx`, `vpaddsb_avx`, `vpaddsw_avx`, `vpand_avx`, `vpandn_avx`, `vpcmpgtd_avx`, `vpcmpgtw_avx`, `vpmaddubsw_avx`, `vpmaddwd_avx`, `vpmaxsd_avx`, `vpmaxuw_avx`, `vpminsw_avx`, `vpminuw_avx`, `vpmuldq_avx`, `vpmulhw_avx`, `vpmulld_avx`, `vpsadbw_avx`, `vpslld_avx`, `vpsrad_avx`, `vpsravd_avx2`, `vpsraw_avx`, `vpsrldq_avx`, `vpsubsw_avx`, `vpsubusw_avx`, `vpunpckhqdq_avx`, `vpunpckhwd_avx`, `vpunpcklqdq_avx`, `vshufps_avx`, `vsubpd_avx`

## What this does not show

- Nothing about AArch64 or any other ISA. The CI arm runner executes the same
  harness but its ledger was not collected for this document.
- Nothing for the 4 no-output userops; barriers and locks need a behavioural
  oracle, not a state diff.
- Only the cases the harness generates (curated, constructor-directed, verify
  gate fixtures, 3000 random byte strings). A userop absent from the ledger was
  not reached, which is not the same as not being wrong.
- It does not change `ImplementationAvailability` or any registry entry:
  promoting an entry to `Verified` belongs to P0-3 and needs this ledger as an
  input, per backend and per language.

## Controls

- With the zero variant disabled the ledger reports 0 witnessed and the
  `aesdec` assertion in `native_differential` fails
  (`... the userop witness is broken`). Restored afterwards.
- `Ledger::assert_accounted` fails the test if an agreed case is not exactly one
  of witnessed / not discriminating / variant failed.
- Unit tests for the variant builder, the userop listing and the unanswered
  parser (`userop_evidence::tests`).
- `cargo test -p fission-emulator --test native_differential`: 32 passed, 2
  ignored (pre-existing), 0 failed; no baseline divergence changed.

## Reproduce

```bash
FISSION_NATIVE_DIFF_USEROP_LEDGER=/path/ledger.md \
  cargo test -p fission-emulator --test native_differential -- --test-threads=1 native_differential
```

## Appendix: ledger


host: Intel(R) Xeon(R) Processor @ 2.30GHz; seed: 0x5eedf15510a00001

| userop | compared | agreed | witnessed | not discriminating | variant failed | no output | unanswered |
|---|---:|---:|---:|---:|---:|---:|---:|
| `LOCK` | 153 | 0 | 0 | 0 | 0 | 153 | 0 |
| `UNLOCK` | 153 | 0 | 0 | 0 | 0 | 153 | 0 |
| `XACQUIRE` | 24 | 0 | 0 | 0 | 0 | 24 | 0 |
| `XRELEASE` | 2 | 0 | 0 | 0 | 0 | 2 | 0 |
| `aesdec` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `aesimc` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `aeskeygenassist` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `blendpd` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `blendps` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `blendvpd` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `blendvps` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `divpd` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `divps` | 6 | 6 | 6 | 0 | 0 | 0 | 0 |
| `dppd` | 28 | 28 | 27 | 1 | 0 | 0 | 0 |
| `dpps` | 28 | 25 | 24 | 1 | 0 | 0 | 0 |
| `extractps` | 53 | 53 | 48 | 5 | 0 | 0 | 0 |
| `insertps` | 30 | 30 | 29 | 1 | 0 | 0 | 0 |
| `maskmovdqu` | 0 | 0 | 0 | 0 | 0 | 0 | 12 |
| `maxpd` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `maxps` | 29 | 29 | 29 | 0 | 0 | 0 | 0 |
| `minpd` | 29 | 29 | 29 | 0 | 0 | 0 | 0 |
| `minps` | 32 | 32 | 32 | 0 | 0 | 0 | 0 |
| `movmskpd` | 28 | 28 | 19 | 9 | 0 | 0 | 0 |
| `movmskps` | 32 | 32 | 26 | 6 | 0 | 0 | 0 |
| `mpsadbw` | 28 | 28 | 28 | 0 | 0 | 0 | 4 |
| `pabsb` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pabsd` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `packssdw` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `packsswb` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `packusdw` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `paddsb` | 29 | 29 | 29 | 0 | 0 | 0 | 0 |
| `paddusw` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pblendvb` | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| `pblendw` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pcmpestri` | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| `pcmpestrm` | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| `pcmpistri` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `pcmpistrm` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `phaddd` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `phaddsw` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `phaddw` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `phminposuw` | 28 | 28 | 22 | 6 | 0 | 0 | 0 |
| `phsubd` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `phsubsw` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `phsubw` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `pmaddubsw` | 28 | 28 | 27 | 1 | 0 | 0 | 0 |
| `pmaddwd` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pmovsxbd` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `pmovsxbq` | 4 | 4 | 1 | 3 | 0 | 0 | 0 |
| `pmovsxbw` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pmovsxdq` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pmovsxwd` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pmovsxwq` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `pmovzxbd` | 28 | 28 | 27 | 1 | 0 | 0 | 0 |
| `pmovzxbq` | 5 | 5 | 4 | 1 | 0 | 0 | 0 |
| `pmovzxbw` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pmovzxdq` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `pmovzxwd` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `pmovzxwq` | 28 | 28 | 25 | 3 | 0 | 0 | 0 |
| `pmuldq` | 28 | 28 | 27 | 1 | 0 | 0 | 0 |
| `pmulhrsw` | 28 | 28 | 27 | 1 | 0 | 0 | 0 |
| `pmulhuw` | 28 | 28 | 28 | 0 | 0 | 0 | 4 |
| `pmulhw` | 28 | 28 | 27 | 1 | 0 | 0 | 0 |
| `pmulld` | 28 | 28 | 27 | 1 | 0 | 0 | 0 |
| `psadbw` | 30 | 30 | 30 | 0 | 0 | 0 | 0 |
| `pshufb` | 28 | 28 | 26 | 2 | 0 | 0 | 0 |
| `pshufhw` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `pshuflw` | 28 | 28 | 28 | 0 | 0 | 0 | 0 |
| `psignb` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `psignd` | 5 | 5 | 4 | 1 | 0 | 0 | 0 |
| `psignw` | 28 | 28 | 27 | 1 | 0 | 0 | 4 |
| `psllw` | 56 | 56 | 30 | 26 | 0 | 0 | 0 |
| `psraw` | 57 | 57 | 54 | 3 | 0 | 0 | 0 |
| `psubsb` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `psubsw` | 29 | 29 | 29 | 0 | 0 | 0 | 0 |
| `psubusb` | 29 | 29 | 27 | 2 | 0 | 0 | 0 |
| `roundpd` | 388 | 388 | 337 | 51 | 0 | 0 | 0 |
| `roundps` | 388 | 388 | 370 | 18 | 0 | 0 | 0 |
| `roundsd` | 389 | 389 | 388 | 1 | 0 | 0 | 0 |
| `roundss` | 388 | 388 | 388 | 0 | 0 | 0 | 0 |
| `sha1msg1_sha` | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `sha1msg2_sha` | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| `sha1nexte_sha` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `sha1rnds4_sha` | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| `sha256msg2_sha` | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `sqrtpd` | 30 | 30 | 30 | 0 | 0 | 0 | 0 |
| `sqrtps` | 30 | 30 | 30 | 0 | 0 | 0 | 0 |
| `vaddsubpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vaesdec_vaes` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vaesdeclast_vaes` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `vblendmps_avx512vl` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `vblendps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vblendvpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vblendvps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcmppd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcmpps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 34 |
| `vcmpsd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `vcmpss_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcomisd_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcvtdq2pd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `vcvtdq2ps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| `vcvtpd2dq_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcvtpd2ps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `vcvtps2dq_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vcvtps2pd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vcvtps2ph_f16c` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcvtsd2usi_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcvtsi2sd_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcvtsi2sh_avx512fp16` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vcvtss2usi_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `vcvttph2dq_avx512fp16` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vcvttsd2si_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vcvttsh2si_avx512fp16` | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| `vcvttss2si_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vcvttss2usi_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vdivpd_avx` | 2 | 2 | 2 | 0 | 0 | 0 | 0 |
| `vdppd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vextractps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vgatherdps` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vgf2p8affineinvqb_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vgf2p8affineqb_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vhaddps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vhsubpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vinsertps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vmaskmovps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmaxpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmaxps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmaxsd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vmaxsh_avx512fp16` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmaxss_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vminpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `vminps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovdqu32_avx512vl` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovhlps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovhpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| `vmovhpd_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovhps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| `vmovhps_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `vmovlhps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovlpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovlpd_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovlps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| `vmovlps_avx512f` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovmskpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovmskps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovntdq_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovntdqa_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vmovntpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovntpd_avx512vl` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovntps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovntps_avx512vl` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmovshdup_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vmovsldup_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vmpsadbw_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `vpackssdw_avx` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpackuswb_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpaddq_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vpaddsb_avx` | 3 | 3 | 3 | 0 | 0 | 0 | 0 |
| `vpaddsw_avx` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpalignr_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| `vpand_avx` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpandn_avx` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpcmpeqd_avx` | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| `vpcmpestri_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `vpcmpestrm_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vpcmpgtd_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpcmpgtw_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpcmpistrm_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vpermilpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `vpermilps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `vpgatherdd` | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| `vphsubd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vpinsrb_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vpinsrw_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| `vpmaddubsw_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpmaddwd_avx` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpmaskmovd_avx2` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vpmaxsd_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpmaxuw_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpminsw_avx` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpminuw_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpmuldq_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpmulhw_avx` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpmulld_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpmullw_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vpmuludq_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vpsadbw_avx` | 2 | 2 | 2 | 0 | 0 | 0 | 0 |
| `vpslld_avx` | 8 | 8 | 4 | 4 | 0 | 0 | 0 |
| `vpslldq_avx` | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| `vpsllq_avx` | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| `vpsllw_avx` | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| `vpsrad_avx` | 6 | 6 | 6 | 0 | 0 | 0 | 0 |
| `vpsravd_avx2` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpsraw_avx` | 4 | 4 | 2 | 2 | 0 | 0 | 0 |
| `vpsrld_avx` | 6 | 6 | 0 | 6 | 0 | 0 | 0 |
| `vpsrldq_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpsrlq_avx` | 5 | 5 | 0 | 5 | 0 | 0 | 0 |
| `vpsrlw_avx` | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| `vpsubb_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vpsubsw_avx` | 1 | 1 | 1 | 0 | 0 | 0 | 0 |
| `vpsubusw_avx` | 2 | 2 | 1 | 1 | 0 | 0 | 0 |
| `vpsubw_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vpunpckhqdq_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpunpckhwd_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vpunpcklqdq_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vrcpps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 3 |
| `vrcpss_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vroundpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vroundps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vroundsd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vrsqrtps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vrsqrtss_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| `vshufps_avx` | 4 | 4 | 4 | 0 | 0 | 0 | 0 |
| `vsqrtps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| `vsubpd_avx` | 3 | 3 | 3 | 0 | 0 | 0 | 0 |
| `vunpckhps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vunpcklpd_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
| `vunpcklps_avx` | 0 | 0 | 0 | 0 | 0 | 0 | 4 |
