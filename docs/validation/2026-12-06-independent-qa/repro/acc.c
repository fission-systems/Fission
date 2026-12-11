#define NI __attribute__((noinline, used))
struct node { int v; struct node *next; };
NI int popc(unsigned x) { int c = 0; while (x) { c += x & 1; x >>= 1; } return c; }
NI int list_len(const struct node *n) { int c = 0; while (n) { c++; n = n->next; } return c; }
NI int gcd(int a, int b) { while (b) { int t = a % b; a = b; b = t; } return a; }
NI int overflow_add(int a, int b) { int r; return __builtin_add_overflow(a, b, &r) ? 0x7fffffff : r; }
int main(int c, char **v) { struct node n2 = {2, 0}, n1 = {1, &n2}; (void)v; return popc(c) + list_len(&n1) + gcd(c * 12, 8) + overflow_add(c, 0x7ffffff0); }
