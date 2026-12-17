// MSVC-ABI RTTI fixture for the C++ vtable/base-class recovery. The shapes:
//
//   A            two virtual functions
//   B            one virtual function
//   C : A, B     overrides A::f1, adds h; two vtables (offset 0 and the B
//                sub-object's)
//   D : C        overrides h only, so f0/f1 are inherited unchanged
//   E, F         unrelated classes whose `v` has identical code; the linker
//                folds the two into one function that sits in slot 0 of both
//   G            `p` and `q` have identical code and fold into one function
//                that sits in slots 0 and 1 of the same class
//
// Built twice, for the 32-bit (absolute pointers, COL signature 0) and the
// 64-bit (image-relative, signature 1) RTTI layouts:
//
//   clang-cl --target=x86_64-pc-windows-msvc /c /Od /Z7 /GS- /GR /Gy /Brepro \
//       -fdebug-compilation-dir=. -gno-codeview-command-line \
//       msvc_rtti_vtables.cpp /Fox64_msvc_rtti_vtables.obj
//   lld-link /DEBUG /Brepro /NODEFAULTLIB /ENTRY:entry /SUBSYSTEM:CONSOLE \
//       /OPT:REF /OPT:ICF /FORCE:UNRESOLVED /PDBSOURCEPATH:C:\src \
//       /PDB:x64_msvc_rtti_vtables.pdb /PDBALTPATH:x64_msvc_rtti_vtables.pdb \
//       x64_msvc_rtti_vtables.obj /OUT:x64_msvc_rtti_vtables.exe
//
// and the same with --target=i686-pc-windows-msvc and an x86_ prefix.
// /FORCE:UNRESOLVED leaves the C runtime's `type_info` vtable at zero; the
// image is never run. The PDB's public symbols (`??_7` vtables) are the
// independent answer the loader's recovery is checked against.
struct A {
    virtual int f0() { return 1; }
    virtual int f1() { return 2; }
    int a;
};
struct B {
    virtual int g0() { return 3; }
    int b;
};
struct C : A, B {
    int f1() override { return 4; }
    virtual int h() { return 5; }
    int c;
};
struct D : C {
    int h() override { return 6; }
};
struct E {
    virtual int v() { return 7; }
};
struct F {
    virtual int v() { return 7; }
};
struct G {
    virtual int p() { return 9; }
    virtual int q() { return 9; }
};

__declspec(noinline) int call_a(A *a) { return a->f0() + a->f1(); }
__declspec(noinline) int call_b(B *b) { return b->g0(); }
__declspec(noinline) int call_c(C *c) { return c->h(); }
__declspec(noinline) int call_e(E *e) { return e->v(); }
__declspec(noinline) int call_f(F *f) { return f->v(); }
__declspec(noinline) int call_g(G *g) { return g->p() + g->q(); }

extern "C" int entry(void) {
    C c;
    D d;
    E e;
    F f;
    G g;
    return call_a(&c) + call_b(&c) + call_c(&d) + call_a(&d) + call_e(&e) +
           call_f(&f) + call_g(&g);
}
