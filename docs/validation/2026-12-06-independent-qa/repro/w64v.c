#define NI __attribute__((noinline, used))
int g_counter;
NI void bump(int k) { g_counter += k; }
int main(int c, char **v) { (void)v; bump(c); return g_counter; }
