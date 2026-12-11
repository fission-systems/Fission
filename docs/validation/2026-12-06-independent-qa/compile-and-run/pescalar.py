#!/usr/bin/env python3
"""PE scalar compile-and-run oracle.
Reference = the PE build's OWN machine code: every section is mapped at ImageBase+VA (MAP_FIXED_NOREPLACE) inside a
Linux harness and the function is called through a pointer with the Windows ABI (ms_abi on x64, cdecl on x86).
Printed = fission_cli decomp text compiled verbatim (gcc -O0 -fwrapv), as in scalar.py.
usage: pescalar.py <fission_cli> <scalar.py> <pe-dir-with-.exe-and-.map> <outdir>  (jobs on stdin: '<build> <fn>')"""
import os, re, subprocess, sys, shutil
CLI, SCALAR, PED, OUT = sys.argv[1:5]
src = open(SCALAR).read().split('\ndef main():')[0]
sys.argv = [SCALAR, CLI, os.path.dirname(os.path.dirname(SCALAR)), PED, OUT]
g = {'__file__': SCALAR}; exec(src, g)
SIG, inputs, lit, PRELUDE = g['SIG'], g['inputs'], g['lit'], g['PRELUDE']
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import pe
os.makedirs(OUT, exist_ok=True); os.chdir(OUT); shutil.copy(PRELUDE, 'prelude.h')
def loader(img):
    out = ['#include <sys/mman.h>\n#include <string.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>']
    calls = []
    for i, s in enumerate(img['secs']):
        if s['name'] in ('.reloc', '.pdata'): continue
        data = s['data']
        out.append(f'static const unsigned char sec{i}[{max(len(data),1)}] = {{{",".join(str(x) for x in data) or "0"}}};')
        va = img['base'] + s['va']; size = (max(s['vsz'], len(data)) + 0xfff) & ~0xfff
        calls.append(f'  {{ void *p = mmap((void*)(uintptr_t){va:#x}ull, {size:#x}, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0);'
                     f' if (p != (void*)(uintptr_t){va:#x}ull) {{ perror("mmap {s["name"]}"); exit(97); }} memcpy(p, sec{i}, {len(data)}); }}')
    out.append('void map_image(void) {\n' + '\n'.join(calls) + '\n}')
    return '\n'.join(out)
for line in sys.stdin.read().split('\n'):
    if not line.strip(): continue
    build, fn = line.split()
    exe = os.path.join(PED, build + '.exe'); mp = os.path.join(PED, build + '.map')
    img = pe.parse(exe); x64 = img['pe64']
    sym = fn if x64 else '_' + fn
    m = [l.split() for l in open(mp) if len(l.split()) >= 3 and l.split()[1] == sym]
    tag = f'{build}_{fn}'
    if not m: print(f'{tag:28s} no symbol', flush=True); continue
    addr = hex(int(m[0][2], 16))
    text = subprocess.run([CLI, 'decomp', exe, '--addr', addr], capture_output=True, text=True).stdout
    text = '\n'.join(l for l in text.splitlines() if not l.startswith('//') and not re.match(r'extern \w+ __(sborrow|scarry)\(', l))
    # the printer names a symbol-less PE function sub_<addr>; rename whatever it called the function at this address
    mm = re.search(r'^\s*(?:static\s+)?[A-Za-z_][\w\s\*]*?\s*\b(\w+)\s*\([^;{]*\)\s*\{', text, re.M)
    pname = mm.group(1) if mm else fn
    text = re.sub(r'\b%s\b' % re.escape(pname), 'printed_' + fn, text)
    open(f'p_{tag}.c', 'w').write('#include "prelude.h"\n' + text + '\n')
    ret, args, _ = SIG[fn]
    m2 = re.search(r'^\s*(?:static\s+)?([A-Za-z_][\w\s\*]*?)\s*\bprinted_%s\s*\(' % fn, text, re.M)
    pret = m2.group(1).strip() if m2 else ret
    ins = inputs(fn); proto = ', '.join(args)
    arr = ',\n'.join('{' + ', '.join(lit(t, v) for t, v in zip(args, tup)) + '}' for tup in ins)
    fields = ' '.join(f'{t} a{i};' for i, t in enumerate(args)); call = ', '.join(f'in[k].a{i}' for i in range(len(args)))
    fmt = ' '.join('%lld' for _ in args); pr = ', '.join(f'(long long)in[k].a{i}' for i in range(len(args)))
    abi = '__attribute__((ms_abi))' if x64 else '__attribute__((cdecl))'
    drv = f'''{loader(img)}
#include "prelude.h"
int g_last; int ext(int x) {{ return x * 3 + g_last; }} void ext_void(int *p) {{ *p += 1; }}
typedef {ret} ({abi} *ref_t)({proto}); {pret} printed_{fn}();
struct in_t {{ {fields} }}; static struct in_t in[] = {{
{arr}
}};
int main(void) {{ map_image(); ref_t ref = (ref_t)(uintptr_t){addr}ull; int bad = 0; long n = sizeof in / sizeof in[0];
  for (long k = 0; k < n; k++) {{ {ret} r = ref({call}); {ret} p = ({ret})printed_{fn}({call});
    if (r != p) {{ if (!bad) printf("first: args {fmt} ref %lld printed %lld\\n", {pr}, (long long)r, (long long)p); bad++; }} }}
  printf("bad=%d of %ld\\n", bad, n); return 0; }}
'''
    open(f'd_{tag}.c', 'w').write(drv)
    cc = ['gcc'] if x64 else ['gcc', '-m32', '-no-pie']
    c = subprocess.run(cc + ['-O0', '-w', '-fwrapv', '-fno-strict-aliasing', '-I.', '-o', f'x_{tag}', f'p_{tag}.c', f'd_{tag}.c'], capture_output=True, text=True)
    if c.returncode:
        err = [l for l in c.stderr.splitlines() if 'error' in l][:1]
        print(f'{tag:28s} {addr:10s} DOES NOT COMPILE: {(err[0] if err else c.stderr)[:120]}', flush=True); continue
    try:
        r = subprocess.run([f'./x_{tag}'], capture_output=True, text=True, timeout=60)
        ls = r.stdout.strip().splitlines()
        print(f'{tag:28s} {addr:10s} rc={r.returncode} {ls[-1] if ls else ""}  {ls[0] if len(ls) > 1 else ""}', flush=True)
    except subprocess.TimeoutExpired:
        print(f'{tag:28s} {addr:10s} TIMEOUT', flush=True)
