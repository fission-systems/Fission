#define NI __attribute__((noinline, used))
NI int nested(int a, int b, int c) {
  if (a > 0) { if (b > 0) return c ? 1 : 2; else return 3; }
  else if (a == 0 && b != c) return 4;
  return 5;
}
int main(int c, char **v) { (void)v; return nested(c, 1, 2); }
