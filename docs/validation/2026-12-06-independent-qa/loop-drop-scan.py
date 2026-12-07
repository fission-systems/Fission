#!/usr/bin/env python3
"""Find loops that the raw p-code CFG has but the printed C does not.

Usage: loop-drop-scan.py <fission_cli> <qa-dir> <binary>...

For every function of qa1.c/qa2.c (in <qa-dir>) found in `decomp --all`:
  - back edges of `pcode-topology` by dominance (edge n->h with h dominating n);
  - the printed C has a loop if it has while/for/do or a backward goto.
A function with a back edge and no printed loop is reported. Known false
positives: a recursive call (the topology links it to the entry block) and a
`call __stack_chk_fail` fall-through into the next function. Trace every hit.
"""
import re, subprocess, sys

cli, qa, bins = sys.argv[1], sys.argv[2], sys.argv[3:]
src = open(f'{qa}/qa1.c').read() + open(f'{qa}/qa2.c').read()
user = set(re.findall(r'\b([a-z_][a-z0-9_]*)\s*\(', src)) - {'main'}
hdr = re.compile(r'^// Function: (\S+) @ (0x[0-9a-fA-F]+)')
blk = re.compile(r'block_(\d+) @ (0x[0-9a-f]+) ops=\d+ succ=\[([0-9,]*)\]')

def functions(b):
    out = subprocess.run([cli, 'decomp', b, '--all'], capture_output=True, text=True).stdout
    cur, buf = None, []
    for line in out.splitlines():
        m = hdr.match(line)
        if m:
            if cur: yield cur[0], cur[1], '\n'.join(buf)
            cur, buf = (m[1], m[2]), []
        elif cur:
            buf.append(line)
    if cur: yield cur[0], cur[1], '\n'.join(buf)

def dominators(succ):
    preds = {}
    for i, ss in succ.items():
        for s in ss: preds.setdefault(s, []).append(i)
    allb = set(succ); dom = {i: set(allb) for i in allb}; dom[0] = {0}
    changed = True
    while changed:
        changed = False
        for i in sorted(allb - {0}):
            ps = [dom[p] for p in preds.get(i, []) if p in dom]
            new = ({i} | set.intersection(*ps)) if ps else {i}
            if new != dom[i]: dom[i], changed = new, True
    return dom

def printed_loop(text):
    if re.search(r'\b(while|for)\s*\(|\bdo\s*\{', text): return True
    labels = {m[1]: m.start() for m in re.finditer(r'^\s*([A-Za-z_]\w*):', text, re.M)}
    return any(g[1] in labels and labels[g[1]] < g.start() for g in re.finditer(r'goto (\w+);', text))

for b in bins:
    for name, addr, text in functions(b):
        if name not in user: continue
        topo = subprocess.run([cli, 'pcode-topology', b, '--addr', addr], capture_output=True, text=True, timeout=60).stdout
        succ = {int(i): [int(s) for s in ss.split(',') if s] for i, _, ss in blk.findall(topo)}
        if not succ: continue
        dom = dominators(succ)
        back = [(i, s) for i, ss in succ.items() for s in ss if s in dom.get(i, ())]
        if back and not printed_loop(text):
            print(f'LOOP-DROPPED {b} {name} {addr} back_edges={back}', flush=True)
