/* Fission QA synthetic corpus 1: scalar semantics. Public/synthetic only. */
#include <stdint.h>
#include <stddef.h>

#define NI __attribute__((noinline, used))

int g_counter;
int64_t g_acc;
unsigned char g_buf[16];
int g_table[8] = {3, 1, 4, 1, 5, 9, 2, 6};

NI int sdiv7(int x) { return x / 7; }
NI unsigned udiv7(unsigned x) { return x / 7; }
NI int smod16(int x) { return x % 16; }
NI unsigned umod10(unsigned x) { return x % 10; }
NI int sar3(int x) { return x >> 3; }
NI unsigned shr3(unsigned x) { return x >> 3; }
NI int64_t mul64(int64_t a, int64_t b) { return a * b + 1; }
#ifdef __SIZEOF_INT128__
NI uint64_t umulhi(uint64_t a, uint64_t b) { return (uint64_t)(((__uint128_t)a * b) >> 64); }
#endif
NI int sext8(int x) { return (signed char)x; }
NI unsigned zext8(int x) { return (unsigned char)x; }
NI int sext16(int x) { return (short)x; }
NI int clamp(int v, int lo, int hi) { if (v < lo) return lo; if (v > hi) return hi; return v; }
NI int iabs(int v) { return v < 0 ? -v : v; }
NI int imin(int a, int b) { return a < b ? a : b; }
NI unsigned umax(unsigned a, unsigned b) { return a > b ? a : b; }
NI int sign(int v) { return (v > 0) - (v < 0); }
NI int popc(unsigned x) { int c = 0; while (x) { c += x & 1; x >>= 1; } return c; }
NI int sum_to(int n) { int s = 0; for (int i = 0; i < n; i++) s += i; return s; }
NI int sum_arr(const int *a, int n) { int s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }
NI int count_char(const char *s, char c) { int n = 0; while (*s) { if (*s == c) n++; s++; } return n; }
NI size_t my_strlen(const char *s) { const char *p = s; while (*p) p++; return (size_t)(p - s); }
NI int sw(int x) {
  switch (x) {
  case 0: return 10;
  case 1: return 20;
  case 2: return 35;
  case 3: return 47;
  case 4: return 51;
  case 5: return 66;
  case 6: return 70;
  case 9: return 99;
  default: return -1;
  }
}
NI int sw_sparse(int x) {
  switch (x) {
  case 100: return 1;
  case 2000: return 2;
  case -5: return 3;
  case 77777: return 4;
  default: return 0;
  }
}
NI void bump(int k) { g_counter += k; }
NI void acc(int64_t v) { g_acc ^= v * 3; }
NI void store_bytes(unsigned v) { g_buf[0] = v; g_buf[1] = v >> 8; g_buf[2] = v >> 16; g_buf[3] = v >> 24; }
NI int table_lookup(unsigned i) { return g_table[i & 7]; }
NI int nested(int a, int b, int c) {
  if (a > 0) { if (b > 0) return c ? 1 : 2; else return 3; }
  else if (a == 0 && b != c) return 4;
  return 5;
}
NI int short_circuit(int a, int b) { return (a > 3 && b < 2) || a == b; }
NI int64_t mix64(int64_t a, int32_t b) { return (a << 5) ^ (int64_t)b - (a >> 7); }
NI unsigned rotl(unsigned x, int r) { r &= 31; return (x << r) | (x >> ((32 - r) & 31)); }
NI int cmp_u_s(unsigned a, int b) { return a < (unsigned)b; }
NI int fact(int n) { return n <= 1 ? 1 : n * fact(n - 1); }
NI int fib_iter(int n) { int a = 0, b = 1; while (n-- > 0) { int t = a + b; a = b; b = t; } return a; }
NI int gcd(int a, int b) { while (b) { int t = a % b; a = b; b = t; } return a; }
NI int do_while(int n) { int i = 0; do { i += 3; } while (i < n); return i; }
NI int brk_loop(const int *a, int n, int key) { int i; for (i = 0; i < n; i++) { if (a[i] == key) break; } return i; }
NI int cont_loop(int n) { int s = 0; for (int i = 0; i < n; i++) { if (i % 3 == 0) continue; s += i; } return s; }
NI int nested_loop(int n, int m) { int s = 0; for (int i = 0; i < n; i++) for (int j = 0; j < m; j++) s += i ^ j; return s; }
NI uint16_t bswap16(uint16_t x) { return (uint16_t)((x << 8) | (x >> 8)); }
NI uint32_t bswap32(uint32_t x) { return __builtin_bswap32(x); }
NI int ctz(unsigned x) { return x ? __builtin_ctz(x) : 32; }
NI int bitfield(unsigned x) { return (x >> 4) & 0x3f; }
NI int char_sign(char c) { return c < 0; }
NI int64_t neg64(int64_t x) { return -x; }
NI int bool_not(int x) { return !x; }
NI int overflow_add(int a, int b) { int r; return __builtin_add_overflow(a, b, &r) ? 0x7fffffff : r; }
NI unsigned sat_sub(unsigned a, unsigned b) { return a > b ? a - b : 0; }

int main(int argc, char **argv) {
  (void)argv;
  return sdiv7(argc) + sw(argc);
}
