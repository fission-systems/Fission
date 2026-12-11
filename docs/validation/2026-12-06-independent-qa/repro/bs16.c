#include <stdint.h>
#define NI __attribute__((noinline, used))
NI uint16_t bswap16(uint16_t x) { return (uint16_t)((x << 8) | (x >> 8)); }
NI unsigned hi_byte(uint16_t x) { return x >> 8; }
int main(int c, char **v) { (void)v; return bswap16(c) + hi_byte(c); }
