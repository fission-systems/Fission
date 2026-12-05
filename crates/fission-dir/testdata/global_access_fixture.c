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
 * Stripped, so nothing names the globals: every access is a load or store
 * through a constant address, which the C prints as `DAT_<hex>` (one object
 * of one type) or through a hex address (a table base). The shapes are the
 * ones presentation must not reorder, drop, merge or make conditional: a
 * read before a call that writes the same global, a load through a pointer
 * before a store to a global, a read nothing uses, and a global compared
 * against several constants.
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
