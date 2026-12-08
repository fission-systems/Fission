/* Branchy: Collatz step counts for 1..LIMIT, plus a bubble sort of a small array. */
#include "start.h"
#define LIMIT 60000
static u32 arr[256];
static u32 bench(void) {
    u64 total = 0; u32 best = 0, best_n = 0;
    for (u32 n = 1; n <= LIMIT; n++) {
        u64 x = n; u32 steps = 0;
        while (x != 1) { if (x & 1) x = 3 * x + 1; else x >>= 1; steps++; }
        total += steps;
        if (steps > best) { best = steps; best_n = n; }
    }
    u32 s = 12345;
    for (u32 rep = 0; rep < 40; rep++) {
        for (u32 i = 0; i < 256; i++) { s = s * 1103515245u + 12345u; arr[i] = s >> 8; }
        for (u32 i = 0; i < 256; i++)
            for (u32 j = 0; j + 1 < 256 - i; j++)
                if (arr[j] > arr[j + 1]) { u32 t = arr[j]; arr[j] = arr[j + 1]; arr[j + 1] = t; }
        total += arr[rep];
    }
    return (u32)(total ^ (total >> 8) ^ best ^ best_n);
}
