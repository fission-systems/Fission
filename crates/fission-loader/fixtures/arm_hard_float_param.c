/* Test fixture: ARMv7 AAPCS hard-float scalar entry parameters.
 *
 *   clang -target armv7-none-eabi -mfloat-abi=hard -mfpu=vfpv3 \
 *     -march=armv7-a -O0 -c arm_hard_float_param.c
 *   ld.lld -static -nostdlib -e _start --image-base=0x10000 \
 *     arm_hard_float_param.o -o arm_hard_float_param.elf
 */
volatile int int_sink;
volatile float float_sink;

__attribute__((noinline)) int round_to_int(double val) { return (int)(val + 0.5); }
__attribute__((noinline)) float add_one(float x) { return x + 1.0f; }
__attribute__((noinline)) int mixed(int n, double x) { return n + (int)x; }

void _start(void) {
    int_sink = round_to_int(1.5) + mixed(2, 3.0);
    float_sink = add_one(2.0f);
    for (;;) {}
}
