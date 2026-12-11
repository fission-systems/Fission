#include <stdio.h>
#define NI __attribute__((noinline, used))
int g;
NI int ext(int x) { return x * 3 + g; }
NI int call_cond(int a) { if (a & 1) return ext(a); return ext(-a) + 1; }
int main(int c, char **v) { (void)v; printf("%d %d\n", call_cond(c), call_cond(c + 1)); return 0; }
