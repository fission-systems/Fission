/* Test fixture: internal void result unused, forwarded value used.
 *
 *   clang -target x86_64-linux-gnu -O0 -fno-stack-protector -fno-pic \
 *     -c void_unobserved_return.c
 *   ld.lld -static -nostdlib -e _start --image-base=0x10000 \
 *     void_unobserved_return.o -o void_unobserved_return.elf
 */
volatile int sink;

__attribute__((noinline)) static void latch(int x) {
    sink = x + 3;
    if (x > 0) {
        sink = x;
    }
}

__attribute__((noinline)) static int helper_value(int x) { return x + 1; }

__attribute__((noinline)) static int forward_value(int x) { return helper_value(x); }

void _start(void) {
    latch(7);
    sink = forward_value(4);
    for (;;) {}
}
