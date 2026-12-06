/* Local functions whose names collide with well-known library APIs. */
#define NI __attribute__((noinline, used))
NI int sign(int v) { return (v > 0) - (v < 0); }
NI int compress(int a, int b) { return a * 31 + b; }
NI int encrypt(int x) { return x ^ 0x5a5a; }
NI int send(int x) { return x + 1; }
NI int recv(int x, int y) { return x - y; }
NI int hash(unsigned x) { return (int)(x * 2654435761u); }
NI int update(int s, int v) { return s * 7 + v; }
NI int verify(int a, int b) { return a == b; }
NI int init(void) { return 42; }
int main(int c, char **v) { (void)v; return sign(c) + compress(c, 1) + encrypt(c) + send(c) + recv(c, 2) + hash(c) + update(c, 3) + verify(c, 4) + init(); }
