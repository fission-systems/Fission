#include <stdint.h>
#define NI __attribute__((noinline, used))
NI uint8_t byte_add(uint8_t *p) { *p += 200; return *p; }
NI int16_t narrow_store(int16_t *p, int v) { *p = (int16_t)v; return *p; }
NI int use(int c) { uint8_t b = (uint8_t)c; int16_t s; int r = byte_add(&b); return r + narrow_store(&s, c * 3); }
int main(int c, char **v) { (void)v; return use(c); }
