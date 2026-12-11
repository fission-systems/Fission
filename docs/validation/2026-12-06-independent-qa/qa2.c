/* Fission QA synthetic corpus 2: memory, structs, calls. Public/synthetic only. */
#include <stdint.h>

#define NI __attribute__((noinline, used))

struct pt { int x; int y; };
struct rec { char tag; short w; int v; int64_t big; unsigned char flags; };
struct node { int val; struct node *next; };

int g_last;
struct pt g_origin = {1, 2};

NI int ext(int x);
NI int ext(int x) { return x * 3 + g_last; }
NI void ext_void(int *p) { *p += 1; }

NI int pt_dot(const struct pt *a, const struct pt *b) { return a->x * b->x + a->y * b->y; }
NI void pt_set(struct pt *p, int x, int y) { p->x = x; p->y = y; }
NI int rec_sum(const struct rec *r) { return r->tag + r->w + r->v + (int)r->big + r->flags; }
NI void rec_init(struct rec *r, int v) { r->tag = (char)v; r->w = (short)(v * 2); r->v = v; r->big = (int64_t)v << 33; r->flags = 0x80; }
NI int list_len(const struct node *n) { int c = 0; while (n) { c++; n = n->next; } return c; }
NI int list_sum(const struct node *n) { int s = 0; for (; n; n = n->next) s += n->val; return s; }
NI int call_chain(int a) { int b = ext(a); int c = ext(b + 1); return b - c; }
NI int call_in_loop(int n) { int s = 0; for (int i = 0; i < n; i++) s += ext(i); return s; }
NI int call_cond(int a) { if (a & 1) return ext(a); return ext(-a) + 1; }
NI int out_param(int a) { int v = a; ext_void(&v); return v * 2; }
NI void copy_n(unsigned char *d, const unsigned char *s, int n) { for (int i = 0; i < n; i++) d[i] = s[i]; }
NI void fill(int *d, int n, int v) { for (int i = 0; i < n; i++) d[i] = v + i; }
NI int reverse_inplace(int *a, int n) { int i = 0, j = n - 1; while (i < j) { int t = a[i]; a[i] = a[j]; a[j] = t; i++; j--; } return n; }
NI int find_max(const int *a, int n) { if (n <= 0) return -1; int m = a[0]; for (int i = 1; i < n; i++) if (a[i] > m) m = a[i]; return m; }
NI int memcmp_like(const unsigned char *a, const unsigned char *b, int n) { for (int i = 0; i < n; i++) if (a[i] != b[i]) return a[i] - b[i]; return 0; }
NI int set_global(int v) { g_last = v; return g_origin.x + v; }
NI int16_t narrow_store(int16_t *p, int v) { *p = (int16_t)v; return *p; }
NI uint8_t byte_add(uint8_t *p) { *p += 200; return *p; }
NI int ptr_diff(const int *a, const int *b) { return (int)(b - a); }
NI int idx2d(int (*m)[4], int r, int c) { return m[r][c]; }
NI int many_args(int a, int b, int c, int d, int e, int f, int g, int h) { return a - b + c * d - e + f * g - h; }
NI int64_t mixed_args(char a, short b, int c, int64_t d) { return a + b + c + d; }
NI int tail_call(int x) { return ext(x + 5); }
NI int fptr_call(int (*f)(int), int x) { return f(x) + 1; }
NI int bsearch_i(const int *a, int n, int k) { int lo = 0, hi = n - 1; while (lo <= hi) { int mid = lo + (hi - lo) / 2; if (a[mid] == k) return mid; if (a[mid] < k) lo = mid + 1; else hi = mid - 1; } return -1; }
NI void bubble(int *a, int n) { for (int i = 0; i < n; i++) for (int j = 0; j + 1 < n - i; j++) if (a[j] > a[j + 1]) { int t = a[j]; a[j] = a[j + 1]; a[j + 1] = t; } }
NI unsigned hash_str(const char *s) { unsigned h = 5381; while (*s) h = h * 33 ^ (unsigned char)*s++; return h; }
NI int parse_int(const char *s) { int sign = 1, v = 0; if (*s == '-') { sign = -1; s++; } while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; } return sign * v; }
NI int state_machine(const char *s) {
  int st = 0;
  for (; *s; s++) {
    switch (st) {
    case 0: st = (*s == 'a') ? 1 : 0; break;
    case 1: st = (*s == 'b') ? 2 : (*s == 'a' ? 1 : 0); break;
    case 2: if (*s == 'c') return 1; st = 0; break;
    }
  }
  return 0;
}

int main(int argc, char **argv) {
  (void)argv;
  return call_chain(argc) + parse_int("12");
}
