# RE-friction needs

The durable backlog of the [RE-friction loop](../RE_FRICTION_LOOP.md): places
where `fission_cli` failed an agent reverse-engineering a binary, each one
replayed by machine before it was filed here.

- `<need_id>.md` -- one need: status, track, evidence tier, instances, both
  predicates and the advisory hypotheses. Written by
  `scripts/repipe/repipe.py cluster`; edit the prose freely, but leave the front
  matter and the trailing `repipe-state` comment to the tools.
- `probes/<need_id>.probe.json` / `.acceptance.json` -- the exact predicates the
  gate ran. The probe asserts the bad behaviour (passed when filed); the
  acceptance asserts the fix (failed when filed). A need closes when its
  acceptance passes on `main` and its probe no longer fires.
- `rounds/<NNN>/` -- one tester round: every harvested report
  (`observations.jsonl`), per-tester cost, grade and tool-call meter
  (`testers.json`), every gate verdict with its reason (`gate.json`), and a
  summary (`README.md`). Rejected reports are kept here, not deleted: an empty
  `already-supported` bucket would mean the gate is not testing anything.

List and check them:

```bash
python3 scripts/repipe/repipe.py needs list
python3 scripts/repipe/repipe.py needs check
```
