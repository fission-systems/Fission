/*
 * A `void` function whose machine code leaves a value in `rax`.
 * Built into `void_tail_call_fixture.so`, checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -O2 -g -fno-inline -fPIC -shared \
 *     -fuse-ld=lld -Wl,--build-id=none -o void_tail_call_fixture.so void_tail_call_fixture.c
 *
 * `dispatch_value` is `void` in the debug info. It ends in a tail jump to an
 * imported function that returns `int`, so its only exit leaves that callee's
 * result in `rax` although the source returns nothing. PreHIR sees the
 * callee's value returned; the debug info says there is none. Strip the debug
 * info (as for a `void` the decompiler inferred) and the register is a result
 * again, so the verifier has to compare it. No path reaches a `ret`, so a
 * return register that is unwritten on some path never makes this function
 * `void` on its own.
 */
extern int callee_a(int);

void dispatch_value(int x) { (void)callee_a(x); }
