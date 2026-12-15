#include <stdio.h>
#define NI __attribute__((noinline, used))
NI int sum_rec(int n) { return n <= 0 ? 0 : n + sum_rec(n - 1); }
int main(int c, char **v) { (void)v; printf("%d\n", sum_rec(c + 4)); return 0; }
