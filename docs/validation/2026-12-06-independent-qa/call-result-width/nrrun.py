import re, subprocess, sys
cli = {'main': sys.argv[1], 'pr': sys.argv[2]}
FN = ['f_trunc', 'f_h', 'f_ctl', 'f_neg', 'f_add']
XS = ['0', '1', '0x100', '0x1ff', '-1', '0x7fffffff', '0x80000000L', '-256', '0x500000000L', '0x12345600L']
for b in ['nr_gcc_O0', 'nr_gcc_O2', 'nr_clang_O0', 'nr_clang_O2']:
    syms = dict((l.split()[2], '0x' + l.split()[0]) for l in subprocess.run(['nm', b], capture_output=True, text=True).stdout.splitlines() if len(l.split()) == 3)
    for fn in FN:
        row = []
        for v in ['main', 'pr']:
            out = subprocess.run([cli[v], 'decomp', b, '--addr', syms[fn]], capture_output=True, text=True).stdout
            body = out[out.find('\n', out.find('// Function')) + 1:] if '// Function' in out else out
            body = re.sub(r'\b%s\b' % fn, 'printed_' + fn, body)
            m = re.search(r'^([^\n(]*?)\bprinted_%s\s*\(' % fn, body, re.M)
            rt = m.group(1).strip() if m else 'long long'
            pr = '#include "prelude.h"\nunsigned long long g();\nunsigned long long h();\n' + body + '\nlong long call_printed(long x){ return (long long)(int)((%s(*)())printed_%s)(x); }\n' % (rt, fn)
            open(f'p_{b}_{fn}_{v}.c', 'w').write(pr)
            drv = '#include <stdio.h>\n#define NI __attribute__((noinline))\nlong g(long);int h(long);long long call_printed(long);\n'
            drv += 'NI int ref_f_trunc(long x){return (int)g(x)==0;} NI int ref_f_h(long x){return h(x)==0;} NI int ref_f_ctl(long x){return g(x)==0;} NI int ref_f_neg(long x){return h(x)<0;} NI int ref_f_add(long x){return h(x)+1;}\n'
            drv += 'int main(void){long xs[]={%s};int bad=0;for(unsigned i=0;i<sizeof xs/sizeof*xs;i++){int r=ref_%s(xs[i]);int p=(int)call_printed(xs[i]);if(r!=p){bad++;printf("  x=%%lx ref %%d printed %%d\\n",xs[i],r,p);}}printf("bad=%%d of %%d\\n",bad,(int)(sizeof xs/sizeof*xs));return 0;}\n' % (','.join(XS), fn)
            open(f'd_{b}_{fn}_{v}.c', 'w').write(drv)
            c = subprocess.run(['gcc', '-O0', '-fwrapv', '-fno-strict-aliasing', '-w', f'p_{b}_{fn}_{v}.c', f'd_{b}_{fn}_{v}.c', 'lib.c', 'h.s', '-o', f'x_{b}_{fn}_{v}'], capture_output=True, text=True)
            if c.returncode:
                row.append(f'{v}: NO COMPILE ' + c.stderr.strip().splitlines()[0][:100])
                continue
            r = subprocess.run([f'./x_{b}_{fn}_{v}'], capture_output=True, text=True, timeout=10)
            row.append(f'{v}: ' + r.stdout.strip().splitlines()[-1] + ' ' + ' | '.join(r.stdout.strip().splitlines()[:2]))
        print(f'{b:12} {fn:8}', ' || '.join(row))
