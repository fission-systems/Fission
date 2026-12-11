"""Mutation check of the #1995 tests (unanswered userop -> Unknown).

Usage: mutants-1995.py <checkout of main with #1995> <cargo target dir>
Each mutant is one text replacement, restored after its run. Every mutant must
fail at least one test of `ground_truth_unhandled_userop`.
"""
import subprocess, re, sys, os
M=sys.argv[1]; T=sys.argv[2]
GT='crates/fission-dir/src/ground_truth.rs'; ED='crates/fission-dir/src/emu_driver.rs'
muts=[
 ('M1 tree path ignores unanswered userops', GT, 'if !machine.unanswered.is_empty() {', 'if false && !machine.unanswered.is_empty() {'),
 ('M2 all calls trusted (not just those before the first unanswered value)', GT, 'let trusted = machine.calls_before_unanswered.min(machine.calls.len());', 'let trusted = machine.calls.len();'),
 ('M3 failed-run path ignores unanswered userops', GT, 'if !unanswered.is_empty() {\n                        let (failed_calls, trusted)', 'if false && !unanswered.is_empty() {\n                        let (failed_calls, trusted)'),
 ('M4 driver: calls_before_unanswered = all calls', ED, 'self.last_calls_before_unanswered = calls_before_unanswered.unwrap_or(calls.len());', 'self.last_calls_before_unanswered = { let _ = calls_before_unanswered; calls.len() };'),
]
for name,f,old,new in muts:
    p=f'{M}/{f}'; s=open(p).read(); assert s.count(old)==1, name
    open(p,'w').write(s.replace(old,new))
    r=subprocess.run(['cargo','test','-q','-p','fission-dir','--test','integration','ground_truth_unhandled_userop'],cwd=M,capture_output=True,text=True,env={**os.environ,'CARGO_TARGET_DIR':T})
    open(p,'w').write(s)
    out=r.stdout+r.stderr
    res=re.findall(r'test result: \w+\. (\d+) passed; (\d+) failed',out)
    failed=re.findall(r'^    (\S+)$',out,re.M)
    comp='error[' in out and not res
    print(f'{name}: {"COMPILE ERROR" if comp else res} killed_by={[f.split("::")[-1] for f in failed if "::" in f]}', flush=True)
subprocess.run(['git','-C',M,'status','--short'])
