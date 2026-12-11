#!/usr/bin/env python3
"""Generate small reproducible FP/SIMD lane-semantics SMT-LIB microbenchmarks."""
import argparse
from pathlib import Path


def generate(root):
    def write(group, name, logic, body, status):
        path = root / group / (name + ".smt2")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"(set-logic {logic})\n(set-info :status {status})\n{body}\n(check-sat)\n")
    fp = lambda h: f"((_ to_fp 5 11) #x{h})"
    for op, arg, result in (("add", "3e00", "4300"), ("sub", "3e00", "b800"),
                            ("mul", "3e00", "4200"), ("div", "3e00", "3a00"), ("sqrt", "4400", "4000")):
        expr = f"(fp.{op} RNE x" + ("" if op == "sqrt" else " y") + ")"
        head = f"(declare-const x Float16)\n(assert (= x {fp(arg)}))"
        if op != "sqrt":
            head += f"\n(declare-const y Float16)\n(assert (= y {fp('4000')}))"
        check = f"(fp.eq {expr} {fp(result)})"
        for status, pred in (("sat", check), ("unsat", f"(not {check})")):
            write("FP16", f"{op}-{status}", "QF_FP", head + f"\n(assert {pred})", status)
    write("FP16", "convert-sat", "QF_BVFP",
          f"(declare-const x Float16)\n(assert (= x {fp('3e00')}))\n(assert (= ((_ fp.to_sbv 8) RTZ x) #x01))", "sat")
    for width in (128, 256, 512):
        n = width // 32
        extract = lambda var, i: f"((_ extract {32*i+31} {32*i}) {var})"
        for op in ("bvadd", "bvmul", "masked_add"):
            head = f"(declare-const a (_ BitVec {width}))\n(declare-const b (_ BitVec {width}))"
            head += f"\n(assert (= a #x{'00000003'*n}))\n(assert (= b #x{'00000002'*n}))"
            if op == "masked_add":
                head += f"\n(declare-const k (_ BitVec {n}))\n(assert (= k #b{'10'*(n//2)}))"
            terms = []
            for i in reversed(range(n)):
                lhs, rhs = extract("a", i), extract("b", i)
                if op == "masked_add":
                    terms.append(f"(ite (= ((_ extract {i} {i}) k) #b1) (bvadd {lhs} {rhs}) {lhs})")
                else:
                    terms.append(f"({op} {lhs} {rhs})")
            expect = "00000006" if op == "bvmul" else "00000005"
            expect = ("0000000500000003" * (n//2)) if op == "masked_add" else expect * n
            body = head + f"\n(assert (= (concat {' '.join(terms)}) #x{expect}))"
            write(f"SIMD{width}", op, "QF_BV", body, "sat")
    # 8 independent half-precision lanes with common symbolic packed input.
    n = 8
    body = "(declare-const a (_ BitVec 128))\n(assert (= a #x" + "3e00"*n + "))"
    for i in range(n):
        raw = f"((_ extract {16*i+15} {16*i}) a)"
        body += f"\n(assert (fp.eq (fp.add RNE ((_ to_fp 5 11) {raw}) {fp('4000')}) {fp('4300')}))"
    write("SIMD128", "fp16_add", "QF_BVFP", body, "sat")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    generate(parser.parse_args().out)
