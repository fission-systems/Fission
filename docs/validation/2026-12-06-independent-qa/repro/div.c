#define NI __attribute__((noinline, used))
NI int sdiv7(int x) { return x / 7; }
NI unsigned umod10(unsigned x) { return x % 10; }
int main(int c, char **v) { (void)v; return sdiv7(c) + umod10(c); }
