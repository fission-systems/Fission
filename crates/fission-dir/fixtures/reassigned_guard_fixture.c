/*
 * A lookup that tests a value it reassigns between two tests.
 * Built into `reassigned_guard_fixture.so`, checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -O2 -g -fno-inline -fPIC -shared \
 *     -fuse-ld=lld -Wl,--build-id=none -o reassigned_guard_fixture.so \
 *     reassigned_guard_fixture.c
 *   llvm-objcopy --remove-section=.symtab --remove-section=.strtab \
 *     reassigned_guard_fixture.so
 *
 * `seek_id` tests `x`, then `d = getdata(x)`, then tests `d` before tail
 * calling `tocall(d)`. Both tests compile to a jump on the return register
 * to one block that returns 0, and `getdata` writes that register between
 * them. A rewrite that took the first test's outcome for the second one
 * dropped the test of `d`, so the tree called `tocall` where the machine
 * returned 0.
 */
extern int is_type(void *, void *);
extern void *ctx(void);
extern void *find(void *, void *);
extern void *getdata(void *);
extern int tocall(void *);
extern int rare(void);

int seek_id(void *e)
{
    void *x;
    if (__builtin_expect(!is_type(e, ctx()), 0))
        return rare();
    x = find(e, ctx());
    if (x) {
        void *d = getdata(x);
        if (d)
            return tocall(d);
    }
    return 0;
}
