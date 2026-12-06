#include <stdio.h>
#include <string.h>
#include <stdint.h>
struct rec { char tag; short w; int v; int64_t big; unsigned char flags; };
struct node { int val; struct node *next; };
int g_last;
int ext(int x) { return x * 3 + g_last; }
void ext_void(int *p) { *p += 1; }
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
