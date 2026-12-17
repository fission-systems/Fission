/*
 * Unsymbolized globals for `fission_cli verify` (the gate's manifest lists the
 * binary). Built into `global_access_fixture.elf`, checked in next to this
 * file:
 *
 *   clang --target=x86_64-linux-gnu -O1 -fno-inline -fno-pic -nostdlib \
 *     -static -fuse-ld=lld -Wl,--build-id=none -Wl,-e,entry \
 *     -o global_access_fixture.elf global_access_fixture.c
 *   llvm-strip --strip-all global_access_fixture.elf
 *
 * and into `global_access_fixture_aarch64.elf` (byte-identical) by the same
 * two commands with `--target=aarch64-linux-gnu` and that output name.
 *
 * Stripped, so nothing names the globals: every access is a load or store
 * through a constant address, which the C prints as `DAT_<hex>` (one object
 * of one type) or through a hex address (a table base). Two shapes reach
 * the presentation guards on reads of globals through this binary: a read
 * before a call that writes the same global, and a load through a pointer
 * before a store to a global. The other two are in the source but do not
 * reach them, so unit tests cover them (`fission-presentation/src/tests.rs`):
 * `touch`'s unused read is gone before presentation (AArch64 loads into the
 * zero register, which lifting drops; x86-64 loads into the return
 * register, so the decompiled function returns it), and clang turns `classify_state`'s chain into one load and a
 * table lookup, so presentation's switch recovery never sees it.
 */
#define NOINLINE __attribute__((noinline))

unsigned int counter;
unsigned short width16;
unsigned long long wide64 = 7;
int state = 3;
int flag;
volatile int touched;
int table[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

NOINLINE unsigned int bump_counter(void) {
    counter = counter + 1;
    return counter;
}

NOINLINE unsigned long long read_widths(void) {
    return width16 + wide64;
}

NOINLINE int table_at(unsigned int i) {
    return table[i & 15];
}

NOINLINE void write_state(int v) {
    state = v;
}

/* `state` is read before the call that may write it. */
NOINLINE int read_before_call(int v) {
    int before = state;
    write_state(v);
    return before + state;
}

/* `*p` may be `flag`: the load stays before the store. */
NOINLINE int load_before_store(int *p) {
    int t = *p;
    flag = 5;
    return t;
}

/* A read nothing uses is still a read. */
NOINLINE void touch(void) {
    (void)touched;
}

/* Three comparisons of one global: three reads, not one. */
NOINLINE int classify_state(void) {
    if (state == 1) return 10;
    if (state == 2) return 20;
    if (state == 4) return 40;
    return -1;
}

int entry(int *p, unsigned int i) {
    touch();
    return (int)bump_counter() + (int)read_widths() + table_at(i) + read_before_call((int)i) +
           load_before_store(p) + classify_state();
}
