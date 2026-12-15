#include <stdint.h>
#define NI __attribute__((noinline, used))
NI int s16(short b) { return b + 1; }
NI int s16c(short b, int c) { return b + c; }
NI int u8s16(char a, short b) { return a + b; }
NI int64_t mixed_args(char a, short b, int c, int64_t d) { return a + b + c + d; }
int main(int c, char **v) { (void)v; return s16(c) + s16c(c, c) + u8s16(c, c) + (int)mixed_args(c, c, c, c); }
