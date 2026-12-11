#define NI __attribute__((noinline, used))
NI int fact(int n) { return n <= 1 ? 1 : n * fact(n - 1); }
NI unsigned prod_arr(const unsigned *a, int n) { unsigned p = 1; for (int i = 0; i < n; i++) p *= a[i]; return p; }
NI int sum_sq(const int *a, int n) { int s = 0; for (int i = 0; i < n; i++) s += a[i] * a[i]; return s; }
int main(int c, char **v) { unsigned a[12] = {1,2,3,4,5,6,7,8,9,10,11,(unsigned)c}; (void)v; return fact(c + 5) + prod_arr(a, 12) + sum_sq((int*)a, 12); }
