#!/usr/bin/env python3
"""Compile-and-run oracle for scalar-argument functions.
Reference = the SAME source compiled with the SAME compiler and flags as the binary (so it is the
machine semantics of that build, including wrap-around), its symbol renamed to ref_<fn>, all other
symbols made local. Printed = fission_cli decomp text compiled verbatim (gcc -O0 -fwrapv).
usage: scalar.py <fission_cli> <srcdir> <corpusdir> <outdir>  (jobs on stdin: '<build> <fn>')"""
import os, re, subprocess, sys, random
CLI, SRC, CORP, OUT = sys.argv[1:5]
HERE = os.path.dirname(os.path.abspath(__file__))
# cc token of the build name -> (reference compiler, printed-C compiler, objcopy, nm, runner)
A64 = ['qemu-aarch64', '-L', '/usr/aarch64-linux-gnu']
A32 = ['qemu-arm', '-L', '/usr/arm-linux-gnueabihf']
TOOLS = {
 'gcc': (['gcc'], ['gcc'], 'objcopy', 'nm', []),
 'clang': (['clang'], ['gcc'], 'objcopy', 'nm', []),
 'gcc32': (['gcc', '-m32'], ['gcc', '-m32'], 'objcopy', 'nm', []),
 'clang32': (['clang', '-m32'], ['gcc', '-m32'], 'objcopy', 'nm', []),
 'gccA64': (['aarch64-linux-gnu-gcc'], ['aarch64-linux-gnu-gcc', '-fsigned-char'], 'aarch64-linux-gnu-objcopy', 'aarch64-linux-gnu-nm', A64),
 'clangA64': (['clang', '--target=aarch64-linux-gnu'], ['aarch64-linux-gnu-gcc', '-fsigned-char'], 'aarch64-linux-gnu-objcopy', 'aarch64-linux-gnu-nm', A64),
 # the freestanding ARM32/Thumb builds of build-and-verify.sh (`cross arm` / `cross thumb`)
 'arm': (['clang', '--target=armv7a-linux-gnueabihf', '-ffreestanding', '-fno-stack-protector', '-mcpu=cortex-a15', '-marm'], ['arm-linux-gnueabihf-gcc', '-fsigned-char'], 'arm-linux-gnueabihf-objcopy', 'arm-linux-gnueabihf-nm', A32),
 'thumb': (['clang', '--target=armv7a-linux-gnueabihf', '-ffreestanding', '-fno-stack-protector', '-mcpu=cortex-a15', '-mthumb'], ['arm-linux-gnueabihf-gcc', '-fsigned-char'], 'arm-linux-gnueabihf-objcopy', 'arm-linux-gnueabihf-nm', A32),
}
CFP = {'gccA64': [], 'clangA64': [], 'arm': [], 'thumb': []}
PRELUDE = os.path.join(SRC, 'compile-and-run', 'prelude.h')
I32 = [0, 1, -1, 2, -2, 3, 5, -5, 7, -7, 15, 16, 17, 31, 32, 33, 100, -100, 127, 128, -128, -129, 255, 256,
       32767, -32768, 65535, 65536, 2147483647, -2147483648, 0x12345678, -0x12345678, 0x7ffffffe, -2147483647]
rng = random.Random(1)
R32 = [rng.randrange(-2**31, 2**31) for _ in range(300)]
I64 = I32 + [2**32, -2**32, 2**40 + 3, -(2**33) - 1, 2**62, -2**63, 2**63 - 1, 0x123456789abcdef] + [rng.randrange(-2**63, 2**63) for _ in range(100)]
SIG = {
 'f_scale': ('int', ['int'], 'fs'), 'f_avg': ('int', ['int']*2, 'w'), 'f_round3': ('int', ['int'], 'w'),
 'f_cmp': ('int', ['int']*2, 'w'), 'f_fconv': ('int', ['int'], 'fs'), 'f_ll2d': ('long long', ['long long'], 'fl'),
 'f_fdiv': ('int', ['int']*2, 'fdiv'), 'f_clampf': ('int', ['int'], 'w'), 'f_poly': ('int', ['int'], 'fs'),
 'f_sum': ('int', ['int'], 'loop'), 'f_u2f': ('unsigned', ['unsigned'], 'w'), 'f_sel': ('int', ['int']*2, 'w'),
}
def inputs(fn):
    ret, args, k = SIG[fn]; n = len(args)
    if k == 'fs': return [(x,) for x in list(range(-300, 301)) + [rng.randrange(-1000000, 1000001) for _ in range(3000)]]
    if k == 'fl': return [(x,) for x in [0,1,-1,2**53,2**53+1,-(2**53)-1,2**62,-(2**62),2**60+12345] + [rng.randrange(-2**62, 2**62) for _ in range(3000)]]
    if k == 'fdiv': return [(a, b) for a in I32 for b in I32 if not (a == -2**31 and b == -1)] + [tuple(rng.choice(R32) for _ in range(2)) for _ in range(2000)]
    if k == 'loop': return [(x,) for x in range(-5, 400)] + [(x,) for x in I32 if -5 <= x <= 70000]
    if k == 'loop2': return [(a, b) for a in range(-3, 40) for b in range(-3, 40)]
    if k == 'gcd': return [(a, b) for a in range(-40, 41) for b in range(-40, 41)] + [(a, b) for a in I32 for b in I32 if -2**31 not in (a, b)]
    if k == 'sparse': return [(x,) for x in I32 + R32 + [100, 2000, -5, 77777, 99, 101, 1999, 2001, -4, -6, 77776, 77778]]
    if k == 'small3': return [(a, b, c) for a in range(-3, 4) for b in range(-3, 4) for c in range(-3, 4)] + [(a, b, c) for a in I32[:12] for b in I32[:12] for c in I32[:12]]
    if k == 'u16': return [(x,) for x in range(0, 65536)]
    if k == 'i8': return [(x,) for x in range(-128, 128)]
    if k == 'rand8': return [tuple(rng.choice(I32 + R32) for _ in range(8)) for _ in range(3000)]
    if k == 'mixed': return [(a, b, c, d) for a in (-128, -1, 0, 1, 127) for b in (-32768, -1, 0, 1, 32767) for c in I32[:20] for d in I64[:20]]
    dom = I64 if 'long long' in args[0] else I32
    if n == 1: return [(x,) for x in dom + R32 + list(range(-300, 301))]
    if n == 2: return [(a, b) for a in dom for b in (I64 if 'long long' in args[1] else I32)] + [tuple(rng.choice(R32) for _ in range(2)) for _ in range(2000)]
    return [(a, b, c) for a in I32 for b in I32 for c in I32[:16]]
def lit(t, v):
    if t == 'unsigned' or t == 'unsigned long long': v &= (2**32 - 1) if t == 'unsigned' else (2**64 - 1); return f'{v}u' if t == 'unsigned' else f'{v}ull'
    if t == 'long long': return f'(long long){v & (2**64-1)}ull'
    return f'(int){v & 0xffffffff}u'

def rodata_init(binary, text, objdump):
    import struct
    if os.environ.get('FILL_CONST') != '1': return text
    dump = subprocess.run([objdump, '-s', '-j', '.rodata', binary], capture_output=True, text=True).stdout
    mem = {}
    for l in dump.splitlines():
        m = re.match(r'^ ([0-9a-f]+) ((?:[0-9a-f]{2,8} ){1,4})', l)
        if not m: continue
        a = int(m.group(1), 16); hx = m.group(2).replace(' ', '')
        for i in range(0, len(hx), 2): mem[a + i // 2] = int(hx[i:i+2], 16)
    def rep(m):
        t, a = m.group(1), int(m.group(2), 16)
        n = {'double': 8, 'float': 4}.get(t)
        if not n or any(a + i not in mem for i in range(n)): return m.group(0)
        b = bytes(mem[a + i] for i in range(n))
        v = struct.unpack('<d' if n == 8 else '<f', b)[0]
        return f'{t} tmp_{m.group(2)} = {v!r};'
    return re.sub(r'^(double|float) tmp_([0-9a-f]+);', rep, text, flags=re.M)
def main():
    os.makedirs(OUT, exist_ok=True); os.chdir(OUT)
    for line in sys.stdin.read().split('\n'):
        if not line.strip(): continue
        build, fn = line.split()
        prog, cc, opt = build.split('_')  # qa1_gcc_O2
        binary = os.path.join(CORP, build)
        rcc, pcc, objcopy, nmtool, runner = TOOLS[cc]
        nm = subprocess.run([nmtool, binary], capture_output=True, text=True).stdout
        addr = hex(int([l.split()[0] for l in nm.splitlines() if len(l.split()) == 3 and l.split()[2] == fn][0], 16) & (~1 if cc in ('arm', 'thumb') else ~0))  # only Thumb symbols carry bit 0; an x86 function can start at an odd address
        tag = f'{build}_{fn}'
        # reference object: same compiler and flags as the binary
        obj = f'ref_{build}.o'
        if not os.path.exists(obj):
            subprocess.run(rcc + ['-' + opt, '-fno-inline'] + CFP.get(cc, ['-fcf-protection=none']) + ['-c', '-o', obj, os.path.join(SRC, prog + '.c')], check=True)
        robj = f'ref_{tag}.o'
        subprocess.run([objcopy, '--redefine-sym', f'{fn}=ref_{fn}', '-G', f'ref_{fn}'] + [x for r in ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp') for x in ('-G', f'__x86.get_pc_thunk.{r}')] + [obj, robj], check=True)
        sz = lambda f: {l.split()[3]: int(l.split()[1], 16) for l in subprocess.run([nmtool, '-S', f], capture_output=True, text=True).stdout.splitlines() if len(l.split()) == 4}
        same = sz(binary).get(fn) == sz(robj).get('ref_' + fn)
        if not same: print(f'{tag:28s} reference size differs from the binary', flush=True); continue
        text = subprocess.run([CLI, 'decomp', binary, '--addr', addr], capture_output=True, text=True).stdout
        text = '\n'.join(l for l in text.splitlines() if not l.startswith('//') and not re.match(r'extern \w+ __(sborrow|scarry)\(', l))
        text = rodata_init(binary, text, objcopy.replace('objcopy', 'objdump'))
        text = re.sub(r'\b%s\b' % fn, 'printed_' + fn, text)
        if os.environ.get('SIGNED_PARAMS') == '1':
            def _sp(m): return re.sub(r'\bunsigned long long (param_\d+)', r'long long \1', re.sub(r'\buint (param_\d+)', r'int \1', m.group(0)))
            text = re.sub(r'printed_%s\s*\([^)]*\)' % fn, _sp, text)
        open(f'p_{tag}.c', 'w').write('#include "prelude.h"\n' + text + '\n')
        ret, args, _ = SIG[fn]
        m = re.search(r'^\s*(?:static\s+)?([A-Za-z_][\w\s\*]*?)\s*\bprinted_%s\s*\(' % fn, text, re.M)
        pret = m.group(1).strip() if m else ret
        ins = inputs(fn)
        proto = ', '.join(args)
        arr = ',\n'.join('{' + ', '.join(lit(t, v) for t, v in zip(args, tup)) + '}' for tup in ins)
        fields = ' '.join(f'{t} a{i};' for i, t in enumerate(args))
        call = ', '.join(f'in[k].a{i}' for i in range(len(args)))
        fmt = ' '.join('%lld' for _ in args)
        pr = ', '.join(f'(long long)in[k].a{i}' for i in range(len(args)))
        thunks = ''.join(f'unsigned fission_symbol__x5F__x5F_x86_x2E_get_x5F_pc_x5F_thunk_x2E_{r}(void) {{ return 0; }}\n' for r in ('ax','bx','cx','dx','si','di','bp')) if cc.endswith('32') else ''
        drv = f'''#include <stdio.h>
#include "prelude.h"\nint g_last; int ext(int x) {{ return x * 3 + g_last; }}
{thunks} void ext_void(int *p) {{ *p += 1; }}
{ret} ref_{fn}({proto}); {pret} printed_{fn}();
struct in_t {{ {fields} }}; static struct in_t in[] = {{
{arr}
}};
int main(void) {{ int bad = 0; long n = sizeof in / sizeof in[0];
  for (long k = 0; k < n; k++) {{ {ret} r = ref_{fn}({call}); {ret} p = ({ret})printed_{fn}({call});
    if (r != p) {{ if (!bad) printf("first: args {fmt} ref %lld printed %lld\\n", {pr}, (long long)r, (long long)p); bad++; }} }}
  printf("bad=%d of %ld\\n", bad, n); return 0; }}
'''
        open(f'd_{tag}.c', 'w').write(drv)
        import shutil; shutil.copy(PRELUDE, 'prelude.h')
        c = subprocess.run(pcc + ['-O0', '-w', '-fwrapv', '-fno-strict-aliasing', '-I.', '-o', f'x_{tag}', f'p_{tag}.c', f'd_{tag}.c', robj], capture_output=True, text=True)
        if c.returncode:
            err = [l for l in c.stderr.splitlines() if 'error' in l][:1]
            print(f'{tag:28s} {addr:8s} DOES NOT COMPILE: {(err[0] if err else c.stderr)[:120]}', flush=True); continue
        try:
            r = subprocess.run(runner + [f'./x_{tag}'], capture_output=True, text=True, timeout=60)
            ls = r.stdout.strip().splitlines()
            print(f'{tag:28s} {addr:8s} rc={r.returncode} {ls[-1] if ls else ""}  {ls[0] if len(ls) > 1 else ""}', flush=True)
        except subprocess.TimeoutExpired:
            print(f'{tag:28s} {addr:8s} TIMEOUT', flush=True)
main()
