#define NI __attribute__((noinline, used))
NI int clamp(int v, int lo, int hi) { if (v < lo) return lo; if (v > hi) return hi; return v; }
NI int do_while(int n) { int i = 0; do { i += 3; } while (i < n); return i; }
int main(int c, char **v) { (void)v; return clamp(c, 0, 3) + do_while(c); }
