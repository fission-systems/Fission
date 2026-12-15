#define NI __attribute__((noinline))
long g(long x);
int h(long x);
NI int f_trunc(long x) { return (int)g(x) == 0; }
NI int f_h(long x) { return h(x) == 0; }
NI int f_ctl(long x) { return g(x) == 0; }
NI int f_neg(long x) { return h(x) < 0; }
NI int f_add(long x) { return h(x) + 1; }
volatile long sink;
int main(int argc, char **argv) { long x = argc; sink = f_trunc(x) + f_h(x) + f_ctl(x) + f_neg(x) + f_add(x); return 0; }
