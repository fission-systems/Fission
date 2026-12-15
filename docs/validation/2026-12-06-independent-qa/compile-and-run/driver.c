#include <stdio.h>
#include <string.h>
#include <stdint.h>
struct rec { char tag; short w; int v; int64_t big; unsigned char flags; };
struct node { int val; struct node *next; };
struct pt { int x; int y; };
int g_last;
int ext(int x) { return x * 3 + g_last; }
void ext_void(int *p) { *p += 1; }
static int vals[] = {0, 1, -1, 7, -7, 100, -100, 32767, -32768, 65535, 2147483647, -2147483647-1, 0x12345678, -0x12345678};
#define NV (int)(sizeof vals / sizeof vals[0])
static const char *strs[] = {"", "a", "abc", "12", "-345", "8x", "7", "-", "-0", "999999", "abcabc", "xaby", "aabcz", "ababc", "hello world", "\x80\xff\x01", "aaaa", "0123456789", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"};
#define NS (int)(sizeof strs / sizeof strs[0])
static int bad;
#define CHECK(c, ...) do { if (!(c)) { bad++; printf(__VA_ARGS__); } } while (0)
#if defined(F_bubble)
void printed_bubble();
static void ref(int *a, int n) { for (int i = 0; i < n; i++) for (int j = 0; j + 1 < n - i; j++) if (a[j] > a[j + 1]) { int t = a[j]; a[j] = a[j + 1]; a[j + 1] = t; } }
int main(void) { int seeds[][7] = {{5,1,4,2,3,0,6},{3,3,1,2,9,-4,7},{1,2,3,4,5,6,7},{7,6,5,4,3,2,1}};
  for (int s = 0; s < 4; s++) for (int n = 0; n <= 7; n++) { int a[8]={0}, b[8]={0}; memcpy(a, seeds[s], sizeof seeds[s]); memcpy(b, a, sizeof a);
    ref(a, n); printed_bubble(b, n); CHECK(!memcmp(a,b,sizeof a), "seed %d n=%d differs\n", s, n); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_fill)
void printed_fill();
int main(void) { for (int n = 0; n <= 37; n++) for (int v = -3; v <= 3; v += 3) { int a[40], b[40]; memset(a,0x5a,sizeof a); memset(b,0x5a,sizeof b);
    for (int i = 0; i < n; i++) a[i] = v + i; printed_fill(b, n, v); CHECK(!memcmp(a,b,sizeof a), "n=%d v=%d differs\n", n, v); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_copy_n)
void printed_copy_n();
int main(void) { unsigned char s[80]; for (int i = 0; i < 80; i++) s[i] = (unsigned char)(i * 7 + 1);
  for (int n = 0; n <= 70; n++) { unsigned char a[80], b[80]; memset(a,0xee,80); memset(b,0xee,80); memcpy(a, s, n); printed_copy_n(b, s, n);
    CHECK(!memcmp(a,b,80), "n=%d differs\n", n); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_memcmp_like)
int printed_memcmp_like();
static int ref(const unsigned char *a, const unsigned char *b, int n) { for (int i = 0; i < n; i++) if (a[i] != b[i]) return a[i] - b[i]; return 0; }
int main(void) { unsigned char x[16] = "abcdefghijklmno", y[16] = "abcdefgHijklmnz";
  for (int n = 0; n <= 15; n++) { int r = ref(x, y, n), p = printed_memcmp_like(x, y, n), q = ref(y,x,n), pq = printed_memcmp_like(y,x,n);
    CHECK(r == p && q == pq, "n=%d ref %d/%d printed %d/%d\n", n, r, q, p, pq); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_rec_init)
void printed_rec_init();
int main(void) { int vs[] = {0, 1, -1, 127, 128, 40000, -70000, 0x7fffffff};
  for (int k = 0; k < 8; k++) { struct rec a, b; memset(&a,0x77,sizeof a); memset(&b,0x77,sizeof b); int v = vs[k];
    a.tag = (char)v; a.w = (short)(v * 2); a.v = v; a.big = (int64_t)v << 33; a.flags = 0x80; printed_rec_init(&b, v);
    CHECK(!memcmp(&a,&b,sizeof a), "v=%d differs\n", v); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_reverse_inplace)
int printed_reverse_inplace();
static int ref(int *a, int n) { int i = 0, j = n - 1; while (i < j) { int t = a[i]; a[i] = a[j]; a[j] = t; i++; j--; } return n; }
int main(void) { for (int n = 0; n <= 9; n++) { int a[10], b[10]; for (int k = 0; k < 10; k++) a[k] = b[k] = k * 7 - 3;
    int r = ref(a, n); int p = printed_reverse_inplace(b, n); CHECK(!memcmp(a,b,sizeof a) && r == p, "n=%d differs (ret %d vs %d)\n", n, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_find_max)
int printed_find_max();
static int ref(const int *a, int n) { if (n <= 0) return -1; int m = a[0]; for (int i = 1; i < n; i++) if (a[i] > m) m = a[i]; return m; }
int main(void) { int seeds[4][20] = {{3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3,2,3,8,4},{3,-4,2,-1,0,7,-9,12,-30,5,1,1,-2,40,-41,6,0,0,-1,2},{-5,-3,-9,-1,-2,-8,-7,-6,-4,-10,-11,-3,-2,-20,-1,-5,-9,-8,-7,-6},{-1,-2,-3,-4,-5,-6,-7,-8,-9,-10,-11,-12,-13,-14,-15,-16,-17,-18,-19,-20}};
  for (int s = 0; s < 4; s++) for (int n = 0; n <= 20; n++) { int r = ref(seeds[s], n), p = printed_find_max(seeds[s], n); CHECK(r == p, "seed %d n=%d ref %d printed %d\n", s, n, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_bsearch_i)
int printed_bsearch_i();
static int ref(const int *a, int n, int k) { int lo = 0, hi = n - 1; while (lo <= hi) { int mid = lo + (hi - lo) / 2; if (a[mid] == k) return mid; if (a[mid] < k) lo = mid + 1; else hi = mid - 1; } return -1; }
int main(void) { int a[12] = {-40, -9, -7, -3, -1, 0, 2, 5, 8, 13, 21, 34};
  for (int n = 0; n <= 12; n++) for (int k = -41; k <= 35; k++) { int r = ref(a, n, k), p = printed_bsearch_i(a, n, k); CHECK(r == p, "n=%d k=%d ref %d printed %d\n", n, k, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_list_len)
int printed_list_len();
static int ref(const struct node *n) { int c = 0; while (n) { c++; n = n->next; } return c; }
int main(void) { struct node nd[9]; for (int len = 0; len <= 9; len++) { for (int i = 0; i < len; i++) { nd[i].val = i; nd[i].next = i + 1 < len ? &nd[i+1] : 0; } int r = ref(len ? nd : 0), p = printed_list_len(len ? nd : 0); CHECK(r == p, "len=%d ref %d printed %d\n", len, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_pt_dot)
int printed_pt_dot();
static int ref(const struct pt *a, const struct pt *b) { return a->x * b->x + a->y * b->y; }
int main(void) { for (int i = 0; i < NV; i++) for (int j = 0; j < NV; j++) { struct pt a = {vals[i], vals[j]}, b = {vals[j] ^ 5, vals[i] + 3}; int r = ref(&a, &b), p = printed_pt_dot(&a, &b); CHECK(r == p, "%d %d ref %d printed %d\n", vals[i], vals[j], r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_pt_set)
void printed_pt_set();
static void ref(struct pt *p, int x, int y) { p->x = x; p->y = y; }
int main(void) { for (int i = 0; i < NV; i++) for (int j = 0; j < NV; j++) { struct pt a[2], b[2]; memset(a, 0x5a, sizeof a); memset(b, 0x5a, sizeof b); ref(a, vals[i], vals[j]); printed_pt_set(b, vals[i], vals[j]); CHECK(!memcmp(a, b, sizeof a), "%d %d differs\n", vals[i], vals[j]); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_rec_sum)
int printed_rec_sum();
static int ref(const struct rec *r) { return r->tag + r->w + r->v + (int)r->big + r->flags; }
int main(void) { for (int i = 0; i < NV; i++) for (int j = 0; j < NV; j++) { struct rec r; memset(&r, 0x77, sizeof r); r.tag = (char)vals[i]; r.w = (short)vals[j]; r.v = vals[i] ^ vals[j]; r.big = (int64_t)vals[j] << 20 | 0x1234; r.flags = (unsigned char)vals[i]; int a = ref(&r), p = printed_rec_sum(&r); CHECK(a == p, "%d %d ref %d printed %d\n", vals[i], vals[j], a, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_narrow_store)
int printed_narrow_store();
static int16_t ref(int16_t *p, int v) { *p = (int16_t)v; return *p; }
int main(void) { for (int i = 0; i < NV; i++) { int16_t a[3] = {9, 9, 9}, b[3] = {9, 9, 9}; int r = ref(&a[1], vals[i]); int p = (int16_t)printed_narrow_store(&b[1], vals[i]); CHECK(r == p && !memcmp(a, b, sizeof a), "v=%d ref %d printed %d\n", vals[i], r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_byte_add)
int printed_byte_add();
static uint8_t ref(uint8_t *p) { *p += 200; return *p; }
int main(void) { for (int v = 0; v < 256; v += 5) { uint8_t a[3] = {1, (uint8_t)v, 2}, b[3] = {1, (uint8_t)v, 2}; int r = ref(&a[1]); int p = (uint8_t)printed_byte_add(&b[1]); CHECK(r == p && !memcmp(a, b, 3), "v=%d ref %d printed %d\n", v, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_ptr_diff)
int printed_ptr_diff();
static int ref(const int *a, const int *b) { return (int)(b - a); }
int main(void) { int arr[64]; for (int i = 0; i < 64; i += 3) for (int j = 0; j < 64; j += 5) { int r = ref(&arr[i], &arr[j]), p = printed_ptr_diff(&arr[i], &arr[j]); CHECK(r == p, "i=%d j=%d ref %d printed %d\n", i, j, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_idx2d)
int printed_idx2d();
static int ref(int (*m)[4], int r, int c) { return m[r][c]; }
int main(void) { int m[5][4]; for (int k = 0; k < 20; k++) ((int *)m)[k] = k * 11 - 50; for (int r = 0; r < 5; r++) for (int c = 0; c < 4; c++) { int a = ref(m, r, c), p = printed_idx2d(m, r, c); CHECK(a == p, "r=%d c=%d ref %d printed %d\n", r, c, a, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_fptr_call)
int printed_fptr_call();
static int ref(int (*f)(int), int x) { return f(x) + 1; }
int main(void) { for (int i = 0; i < NV; i++) { g_last = 3; int r = ref(ext, vals[i]), p = printed_fptr_call(ext, vals[i]); CHECK(r == p, "x=%d ref %d printed %d\n", vals[i], r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_hash_str)
unsigned printed_hash_str();
static unsigned ref(const char *s) { unsigned h = 5381; while (*s) h = h * 33 ^ (unsigned char)*s++; return h; }
int main(void) { for (int i = 0; i < NS; i++) { unsigned r = ref(strs[i]), p = printed_hash_str(strs[i]); CHECK(r == p, "s=%d ref %u printed %u\n", i, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_parse_int)
int printed_parse_int();
static int ref(const char *s) { int sign = 1, v = 0; if (*s == '-') { sign = -1; s++; } while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; } return sign * v; }
int main(void) { for (int i = 0; i < NS; i++) { int r = ref(strs[i]), p = printed_parse_int(strs[i]); CHECK(r == p, "s=%d ref %d printed %d\n", i, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_state_machine)
int printed_state_machine();
static int ref(const char *s) { int st = 0; for (; *s; s++) { switch (st) { case 0: st = (*s == 'a') ? 1 : 0; break; case 1: st = (*s == 'b') ? 2 : (*s == 'a' ? 1 : 0); break; case 2: if (*s == 'c') return 1; st = 0; break; } } return 0; }
int main(void) { for (int i = 0; i < NS; i++) { int r = ref(strs[i]), p = printed_state_machine(strs[i]); CHECK(r == p, "s=%d ref %d printed %d\n", i, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_sum_arr)
int printed_sum_arr();
static int ref(const int *a, int n) { int s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }
int main(void) { int a[40]; for (int k = 0; k < 40; k++) a[k] = vals[k % NV] + k; for (int n = 0; n <= 40; n++) { int r = ref(a, n), p = printed_sum_arr(a, n); CHECK(r == p, "n=%d ref %d printed %d\n", n, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_count_char)
int printed_count_char();
static int ref(const char *s, char c) { int n = 0; while (*s) { if (*s == c) n++; s++; } return n; }
int main(void) { const char cs[] = {'a', 'z', '\x80', '\xff', '0'}; for (int i = 0; i < NS; i++) for (int k = 0; k < 5; k++) { int r = ref(strs[i], cs[k]), p = printed_count_char(strs[i], cs[k]); CHECK(r == p, "s=%d c=%d ref %d printed %d\n", i, cs[k], r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_my_strlen)
long printed_my_strlen();
static long ref(const char *s) { const char *p = s; while (*p) p++; return (long)(p - s); }
int main(void) { for (int i = 0; i < NS; i++) { long r = ref(strs[i]), p = printed_my_strlen(strs[i]); CHECK(r == p, "s=%d ref %ld printed %ld\n", i, r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_brk_loop)
int printed_brk_loop();
static int ref(const int *a, int n, int key) { int i; for (i = 0; i < n; i++) { if (a[i] == key) break; } return i; }
int main(void) { int a[20]; for (int k = 0; k < 20; k++) a[k] = vals[k % NV]; for (int n = 0; n <= 20; n++) for (int k = 0; k < NV; k++) { int r = ref(a, n, vals[k]), p = printed_brk_loop(a, n, vals[k]); CHECK(r == p, "n=%d key=%d ref %d printed %d\n", n, vals[k], r, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_list_sum)
int printed_list_sum();
int main(void) { struct node n[6]; int vals[6] = {5, -2, 2147483647, 7, -9, 100};
  for (int len = 0; len <= 6; len++) { int s = 0; for (int i = 0; i < len; i++) { n[i].val = vals[i]; n[i].next = i + 1 < len ? &n[i+1] : 0; s += vals[i]; }
    int p = printed_list_sum(len ? &n[0] : 0); CHECK(p == s, "len=%d ref %d printed %d\n", len, s, p); } printf("bad=%d\n", bad); return 0; }
#elif defined(F_call_in_loop) || defined(F_call_cond) || defined(F_call_chain) || defined(F_fact)
int PRINTED();
static int ref(int a) {
#if defined(F_call_in_loop)
  int s = 0; for (int i = 0; i < a; i++) s += ext(i); return s;
#elif defined(F_call_cond)
  if (a & 1) return ext(a); return ext(-a) + 1;
#elif defined(F_call_chain)
  int b = ext(a); int c = ext(b + 1); return b - c;
#else
  return a <= 1 ? 1 : a * ref(a - 1);
#endif
}
int main(void) { int as[] = {-5, -1, 0, 1, 2, 3, 7, 10, 13, 1000, 40000};
  for (int gl = 0; gl <= 1; gl++) for (int k = 0; k < 11; k++) { g_last = gl * 0x40000000; int r = ref(as[k]); g_last = gl * 0x40000000; int p = PRINTED(as[k]);
    CHECK(r == p, "a=%d g_last=%d ref %d printed %d\n", as[k], g_last, r, p); } printf("bad=%d\n", bad); return 0; }
#endif
