/* Test fixture: a caller observes a forwarded floating-point return.
 *
 * `helper_float` computes a double in the floating ABI return carrier and
 * `wrapper_float` returns it after a side-effect store and an integer epilogue
 * that overwrites the integer carrier. `_start` stores the forwarded result.
 * Neither helper nor wrapper may be inferred void.
 *
 *   clang -target x86_64-linux-gnu -O2 -fno-stack-protector -fno-pic \
 *     -c float_forwarded_return.c
 *   ld.lld -static -nostdlib -e _start --image-base=0x10000 \
 *     float_forwarded_return.o -o float_forwarded_return.elf
 */
volatile double in;
volatile double out;
volatile int sink;

__attribute__((noinline)) static double helper_float(double x, double y) {
    out = x;
    return x + y + 1.5;
}

__attribute__((noinline)) static double wrapper_float(double x) {
    double r = helper_float(x, 2.0);
    sink = 9;
    return r;
}

__attribute__((noinline)) static int int_wrapper(void) {
    out = 2.0;
    return 3;
}

void _start(void) {
    out = wrapper_float(in);
    sink = int_wrapper();
    for (;;) {}
}
