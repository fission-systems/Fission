#define NI __attribute__((noinline, used))
NI int sum_to(int n) { int s = 0; for (int i = 0; i < n; i++) s += i; return s; }
NI int sum_odd_step(int n) { int s = 0; for (int i = 1; i <= n; i += 2) s += i; return s; }
int main(int c, char **v) { (void)v; return sum_to(c) + sum_odd_step(c); }
