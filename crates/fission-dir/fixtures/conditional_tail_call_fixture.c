/*
 * A test that picks one of two tail calls.
 * Built into `conditional_tail_call_fixture.so`, checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -O2 -g -fno-inline -fPIC -shared \
 *     -fuse-ld=lld -Wl,--build-id=none -o conditional_tail_call_fixture.so \
 *     conditional_tail_call_fixture.c
 *   llvm-objcopy --remove-section=.symtab --remove-section=.strtab \
 *     conditional_tail_call_fixture.so
 *
 * The argument is already in place for both callees, so the compiler leaves
 * `test esi, esi; je on_b@plt; jmp on_a@plt`: a conditional jump straight to
 * a PLT stub, with the other callee reached by falling through. A lowering
 * that took that jump for an unconditional one printed `on_b()` first and
 * then `return on_a()`, calling both for every input.
 */
extern int on_a(int);
extern int on_b(int);

int pick(int x, int c)
{
    if (c)
        return on_a(x);
    return on_b(x);
}
