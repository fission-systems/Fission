#define NI __attribute__((noinline, used))
/* x0 is overwritten with zero right after being copied away */
__attribute__((naked, used)) unsigned zr_mov(unsigned x)  { __asm__("mov w8, w0\n mov w0, wzr\n add w0, w0, w8\n add w0, w0, #1\n ret"); }
__attribute__((naked, used)) unsigned zr_movz(unsigned x) { __asm__("mov w8, w0\n movz w0, #0\n add w0, w0, w8\n add w0, w0, #1\n ret"); }
__attribute__((naked, used)) unsigned zr_mov7(unsigned x) { __asm__("mov w8, w0\n mov w0, wzr\n add w0, w0, #7\n ret"); }
NI int popc(unsigned x) { int c = 0; while (x) { c += x & 1; x >>= 1; } return c; }
int main(int c, char **v) { (void)v; return zr_mov(c) + zr_movz(c) + zr_mov7(c) + popc(c); }
