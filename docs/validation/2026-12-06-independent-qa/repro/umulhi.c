#include <stdint.h>
#define NI __attribute__((noinline, used))
NI uint64_t umulhi(uint64_t a, uint64_t b) { return (uint64_t)(((__uint128_t)a * b) >> 64); }
int main(int c, char **v) { (void)v; return (int)umulhi((uint64_t)c, ~0ull); }
