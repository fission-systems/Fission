#define NI __attribute__((noinline, used))
NI int fib_iter(int n) { int a = 0, b = 1; while (n-- > 0) { int t = a + b; a = b; b = t; } return a; }
int main(int c, char **v) { (void)v; return fib_iter(c); }
