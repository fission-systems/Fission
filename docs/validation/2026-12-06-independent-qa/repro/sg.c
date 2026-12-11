#include <stdio.h>
#define NI __attribute__((noinline, used))
NI int cnt_desc(const int *a, int n) { int c = 0; for (int i = 0; i + 1 < n; i++) if (a[i] > a[i + 1]) c++; return c; }
NI void swap_desc(int *a, int n) { for (int j = 0; j + 1 < n; j++) if (a[j] > a[j + 1]) { int t = a[j]; a[j] = a[j + 1]; a[j + 1] = t; } }
NI int max_el(const int *a, int n) { int m = a[0]; for (int i = 1; i < n; i++) if (a[i] > m) m = a[i]; return m; }
int main(int c, char **v) { int a[4] = {3, -4, c, 1}; (void)v; swap_desc(a, 4); printf("%d %d %d\n", cnt_desc(a, 4), a[0], max_el(a, 4)); return 0; }
