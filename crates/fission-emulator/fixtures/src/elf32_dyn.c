/* ELF32 dynamic HLE fixture: a PIE/non-PIE i386 or ARM32 guest with a
 * PLT import (puts) and ordinary position-independent code. The checked-in
 * binaries are only executed by Fission's emulator; they are not meant to
 * run on the build host. */
extern int puts(const char *);

__attribute__((noinline)) int rd1(const int *p) { return p[1]; }
__attribute__((noinline)) int add1(int x) { return x + 1; }

static const char msg[] = "hi";
__attribute__((noinline)) int say(void) { return puts(msg); }

int main(void) {
    static int a[4] = {1, 2, 3, 4};
    return rd1(a) + add1(1);
}
