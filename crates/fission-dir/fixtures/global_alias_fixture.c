/*
 * A store through a pointer or a callee may write a global. Each function
 * picks the pointer itself, so `verify --tier ground-truth` sees the aliasing without
 * having to guess a global's address. Built into `global_alias_fixture.elf`,
 * checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -O1 -fno-inline -fno-pic -nostdlib \
 *     -static -fuse-ld=lld -Wl,--build-id=none -Wl,-e,entry \
 *     -o global_alias_fixture.elf global_alias_fixture.c
 *
 * and into `global_alias_fixture_aarch64.elf` by the same command with
 * `--target=aarch64-linux-gnu` and that output name.
 */
#define NOINLINE __attribute__((noinline))

int g = 5;
long long q = 3;
char c = 3;
struct {
    int a, b;
} pair;
int wide[4] = {1, 2, 3, 4};
unsigned char bytes[16];
int other;
const volatile int fixed = 7;

/* The value stored before the pointer store is not what the read gets. */
NOINLINE int store_then_alias(int f, int *o) {
    int *p = f ? &g : o;
    g = 3;
    *p = 9;
    return g;
}

/* A read before the pointer store stays before it. */
NOINLINE int read_then_alias(int f, int *o) {
    int *p = f ? &g : o;
    int before = g;
    *p = 9;
    return before * 10 + g;
}

/* Two updates of one global with a pointer store between them. */
NOINLINE int update_alias_update(int f, int *o) {
    int *p = f ? &g : o;
    g += 5;
    *p = 1;
    g += 5;
    return g;
}

/* The pointer store is on one path only. */
NOINLINE int alias_on_one_path(int f, int *o) {
    int *p = f & 2 ? &g : o;
    g = 3;
    if (f & 1)
        *p = 9;
    return g;
}

/* The pointer store is in a loop between the write and the read. */
NOINLINE int alias_in_loop(int f, int *o) {
    int *p = f ? &g : o;
    g = 3;
    for (int i = 0; i < (f & 3); i++)
        p[0] = i + 9;
    return g;
}

/* A read before a write of the same global keeps the old value. */
NOINLINE int swap_in(int x) {
    int old = g;
    g = x;
    return old;
}

/* A store a pointer load may read stays, though the global is written again. */
NOINLINE int write_read_write(int f, int *o) {
    int *p = f ? &g : o;
    g = 1;
    int seen = *p;
    g = 2;
    return seen;
}

/* A flag computed before the pointer store keeps the old value. */
NOINLINE int flag_across(int f, int *o) {
    int *p = f ? &g : o;
    int z = g == 5;
    *p = 9;
    return z;
}

/* A 64-bit read used once stays before the pointer store. */
NOINLINE long long wide_across(int f, long long *o) {
    long long *p = f ? &q : o;
    long long before = q;
    *p = 9;
    return before + 1;
}

/* What a branch proved about the global does not outlive the pointer store. */
NOINLINE int cond_fact(int f, int *o) {
    int *p = f ? &g : o;
    if (g == 5) {
        *p = 0;
        return g == 5 ? 1 : 2;
    }
    return 3;
}

/* The pointer store in a loop body changes what the next iteration reads. */
NOINLINE int reads_in_loop(int f, int *o) {
    int *p = f ? &g : o;
    g = 3;
    int sum = 0;
    for (int i = 0; i < 4; i++) {
        sum += g;
        *p = i + 7;
    }
    return sum;
}

/* A read before the store and one after it are not the same value. */
NOINLINE int compare_across(int f, int *o) {
    int *p = f ? &g : o;
    int before = g;
    *p = 9;
    return before != g;
}

/* A store to the frame cannot write a global: the read is still `x`. */
NOINLINE int frame_store(int x) {
    volatile int local;
    g = x;
    local = 1;
    return g;
}

/* A store in a loop is a store on every trip, not a loop variable. The
 * volatile accesses keep the compiler from moving it out of the loop. */
NOINLINE int store_in_loop(int n) {
    volatile int *v = &g;
    *v = 3;
    int sum = 0;
    int i = n & 3;
    do {
        sum += *v;
        *v = i;
    } while (i--);
    return sum;
}

NOINLINE void bump(void) { g += 2; }

/* A call on the back edge of a loop changes what the next trip reads. */
NOINLINE int call_in_loop(int n) {
    g = 3;
    int sum = 0;
    int i = n & 3;
    do {
        sum += g;
        bump();
    } while (i--);
    return sum;
}

/* A value loaded before the pointer store and only passed on keeps it. */
NOINLINE long long chain_after_store(int f, long long *o) {
    long long *p = f ? &q : o;
    long long v = q;
    *p = 9;
    o[1] = v;
    o[2] = 1;
    return 0;
}

/* A switch on the value loaded before the pointer store. */
NOINLINE int switch_after(int f, int *o) {
    int *p = f ? &g : o;
    int v = g;
    *p = 9;
    switch (v) {
    case 5:
        return 11;
    case 9:
        return 22;
    case 7:
        return 33;
    default:
        return 44;
    }
}

/* A byte read before the pointer store keeps its old byte. */
NOINLINE int narrow_across(int f, char *o) {
    char *p = f ? &c : o;
    char before = c;
    *p = 1;
    return before * 10;
}

/* The global keeps the value stored to it, not what the counter became. */
NOINLINE int counter_stored(int f, int *o) {
    int *p = f ? &g : o;
    int s = 0;
    g = 1;
    for (int i = 0; i < 3; i++) {
        s += g;
        *p = s;
        s += g;
        g = i;
    }
    return s + g;
}

/* Two fields stored at once and read back one at a time. */
NOINLINE int field_store(int f, int *o) {
    int *p = f ? &pair.a : o;
    pair.a = 4;
    pair.b = 5;
    *p = 9;
    return pair.a * 100 + pair.b;
}

/* A part of a 16-byte object has no name of its own to be read again by. */
NOINLINE int wide_element(int x, int *o) {
    int *p = x & 1 ? &other : o;
    wide[0] = 7;
    *p = x;
    return wide[0];
}

NOINLINE int byte_element(int x, int *o) {
    int *p = x & 1 ? &other : o;
    bytes[3] = 7;
    *p = x;
    return bytes[3];
}

/* A value loaded through a pointer that may be the global stays before the
 * store of a parameter to it. */
NOINLINE int load_before_param_store(int f, int *o) {
    int *p = f & 1 ? &g : o;
    int v = *p + 3;
    g = f;
    return v;
}

/* The same value used in an arm, after a store of the global there. */
NOINLINE int load_before_arm_store(int f, int *o) {
    int *p = f & 1 ? &g : o;
    int t = *(volatile int *)p;
    if (f & 2) {
        g = 9;
        __asm__ volatile("" ::: "memory");
        return t;
    }
    return 0;
}

/* Nothing writes a constant: no temporary holds it across the store. */
NOINLINE int constant_across(int x, int *o) {
    int *p = x & 1 ? &other : o;
    int a = fixed;
    *p = x;
    return a + 1;
}

/* A store of another object does not write `g` either. */
NOINLINE int other_object(int x) {
    int a = g;
    other = x;
    return a + 1;
}

/* Where two stores to a global join, the value is the global. Selecting it
 * again by the branch condition would test what the arm has changed since.
 * Unoptimized, so that the two paths stay joined at one read. */
__attribute__((noinline, optnone)) int negate_if_negative(int x) {
    g = x;
    if (g < 0) {
        bump();
        g = -g;
    }
    return g;
}

unsigned char flag;
unsigned first_count, second_count;
unsigned table[4];

NOINLINE void count(unsigned *p) { *p += 3; }

/* Each arm writes the global that chose it, and the arms' values are used
 * after they join. */
NOINLINE unsigned pick_then_write(unsigned a) {
    unsigned x = a + 1;
    if (flag & 1) {
        a = 0;
        count(&first_count);
        flag = 0;
    } else {
        count(&second_count);
        flag = 1;
    }
    table[x & 3] = table[a & 3];
    return x;
}

int entry(int f, int *o) {
    return store_then_alias(f, o) + read_then_alias(f, o) +
           update_alias_update(f, o) + alias_on_one_path(f, o) +
           alias_in_loop(f, o) + swap_in(f) + write_read_write(f, o) +
           flag_across(f, o) + (int)wide_across(f, (long long *)o) +
           cond_fact(f, o) + reads_in_loop(f, o) + compare_across(f, o) +
           frame_store(f) + store_in_loop(f) + call_in_loop(f) +
           (int)chain_after_store(f, (long long *)o) + switch_after(f, o) +
           narrow_across(f, (char *)o) + counter_stored(f, o) +
           field_store(f, o) + wide_element(f, o) + byte_element(f, o) +
           load_before_param_store(f, o) + load_before_arm_store(f, o) +
           constant_across(f, o) + other_object(f) + negate_if_negative(f) +
           (int)pick_then_write((unsigned)f);
}
