import re, subprocess, sys, os
CLI = sys.argv[1]
jobs = [l.split() for l in sys.stdin.read().splitlines() if l.strip()]
for binary, fn in jobs:
    out = subprocess.run(['nm', binary], capture_output=True, text=True).stdout
    addr = [l.split()[0] for l in out.splitlines() if len(l.split()) == 3 and l.split()[2] == fn and l.split()[1] in 'tT'][0]
    addr = hex(int(addr, 16))
    text = subprocess.run([CLI, 'decomp', binary, '--addr', addr], capture_output=True, text=True).stdout
    # drop comments, and the printer's own extern prototypes for its intrinsics (they conflict with prelude.h)
    text = '\n'.join(l for l in text.splitlines() if not l.startswith('//') and not re.match(r'extern \w+ __(sborrow|scarry)\(', l))
    text = re.sub(r'\b%s\b' % fn, 'printed_' + fn, text)
    tag = f"{os.path.basename(binary)}_{fn}"
    open(f'p_{tag}.c', 'w').write('#include "prelude.h"\n' + text + '\n')
    c = subprocess.run(['gcc', '-O0', '-w', '-fno-strict-aliasing', '-fwrapv', f'-DF_{fn}', f'-DPRINTED=printed_{fn}', '-I.', '-o', f'x_{tag}', f'p_{tag}.c', 'driver.c'], capture_output=True, text=True)
    if c.returncode:
        err = [l for l in c.stderr.splitlines() if 'error' in l][:1]
        print(f'{tag:32s} {addr:8s} DOES NOT COMPILE: {err[0][:110] if err else c.stderr[:110]}'); continue
    try:
        r = subprocess.run([f'./x_{tag}'], capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        # A printed loop that never exits is a wrong result, not a harness failure.
        print(f'{tag:32s} {addr:8s} TIMEOUT after 20 s (printed code does not terminate)'); continue
    lines = r.stdout.strip().splitlines()
    print(f'{tag:32s} {addr:8s} rc={r.returncode} {lines[-1] if lines else ""}  {lines[0] if len(lines) > 1 else ""}')
