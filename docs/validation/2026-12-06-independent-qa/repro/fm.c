#define NI __attribute__((noinline, used))
NI int find_max(const int *a, int n) { if (n <= 0) return -1; int m = a[0]; for (int i = 1; i < n; i++) if (a[i] > m) m = a[i]; return m; }
int main(int c, char **v) { int a[5] = {3, 9, c, 4, 7}; (void)v; return find_max(a, 5); }
