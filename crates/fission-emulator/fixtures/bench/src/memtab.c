/* Memory-heavy: byte-wise copies between .bss buffers and table-driven CRC32. */
#include "start.h"
#define N 32768
static u8 a[N], b[N];
static u32 table[256];
static void copy_bytes(u8 *restrict d, const u8 *restrict s, u32 n) {
    for (u32 i = 0; i < n; i++) { d[i] = s[i]; __asm__ volatile("" ::: "memory"); }
}
static u32 bench(void) {
    for (u32 i = 0; i < 256; i++) {
        u32 c = i;
        for (int k = 0; k < 8; k++) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        table[i] = c;
    }
    u32 s = 1;
    for (u32 i = 0; i < N; i++) { s ^= s << 13; s ^= s >> 17; s ^= s << 5; a[i] = (u8)s; }
    u32 crc = 0xffffffffu;
    for (u32 pass = 0; pass < 60; pass++) {
        copy_bytes(b, a, N);
        for (u32 i = 0; i < N; i++) crc = table[(crc ^ b[i]) & 0xff] ^ (crc >> 8);
        a[pass] ^= (u8)crc;
    }
    return ~crc;
}
