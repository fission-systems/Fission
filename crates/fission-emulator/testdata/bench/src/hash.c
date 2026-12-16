/* Integer hash: fill a .bss buffer with an LCG, then FNV-1a-style 64-bit
   mixing over it, several passes. */
#include "start.h"
#define N 65536
static u64 buf[N / 8];
static u32 bench(void) {
    u64 s = 0x9e3779b97f4a7c15ULL;
    for (u32 i = 0; i < N / 8; i++) { s = s * 6364136223846793005ULL + 1442695040888963407ULL; buf[i] = s; }
    u64 h = 0xcbf29ce484222325ULL;
    for (u32 pass = 0; pass < 400; pass++) {
        for (u32 i = 0; i < N / 8; i++) {
            u64 v = buf[i];
            h ^= v; h *= 0x100000001b3ULL; h ^= h >> 29;
            buf[i] = v + (h & 0xff);
        }
    }
    return (u32)(h ^ (h >> 32) ^ (h >> 16) ^ (h >> 8));
}
