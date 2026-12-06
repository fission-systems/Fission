#define NI __attribute__((noinline, used))
NI unsigned div3(unsigned x) { return x / 3; }
NI unsigned dec_div3(unsigned x) { x = x - 1; return x / 3; }
NI int mul3plus(int n) { unsigned i = (unsigned)n - 1; return (int)(i / 3 * 3) + 3; }
int main(int c, char **v) { (void)v; return div3(c) + dec_div3(c) + mul3plus(c); }
