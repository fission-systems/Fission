/* A jump-table switch at -O0 on PE x64: the index is spilled to the rsp frame
   and reloaded (`mov rax, [rsp]`) in the block that loads the relative table,
   so the dispatch is `table + table[idx]` with the index read from a stack slot.
   Built with
     clang --target=x86_64-pc-windows-msvc -O0 -fno-inline -fno-stack-protector -c sw.c -o sw.obj
     lld-link /entry:main /subsystem:console /nodefaultlib /out:x64_pe_o0_stack_reload_switch.pe sw.obj */
#define NI __attribute__((noinline))
NI int swa(int x) { switch (x) { case 0: return 11; case 1: return 22; case 2: return 33; case 3: return 44; case 4: return 55; case 5: return 66; default: return -7; } }
NI int swb(unsigned x, int y) { switch (x) { case 3: return y + 1; case 4: return y * 2; case 5: return y - 3; case 6: return y ^ 5; case 7: return y << 1; case 9: return -y; default: return 0; } }
NI int swc(int x) { int r = 0; switch (x & 7) { case 0: r = 1; break; case 1: r = 4; break; case 2: r = 9; break; case 3: r = 16; break; case 4: r = 25; break; case 6: r = 49; break; } return r + x; }
int main(void) { return swa(1) + swb(4, 2) + swc(3); }
