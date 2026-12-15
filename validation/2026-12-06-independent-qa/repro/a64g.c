#define NI __attribute__((noinline, used))
int g_counter;
unsigned char g_bss[16];
unsigned char g_data[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
NI void bump(int k) { g_counter += k; }
NI void store_bss(unsigned v) { g_bss[0] = v; g_bss[1] = v >> 8; g_bss[2] = v >> 16; g_bss[3] = v >> 24; }
NI void store_data(unsigned v) { g_data[0] = v; g_data[1] = v >> 8; g_data[2] = v >> 16; g_data[3] = v >> 24; }
int main(int c, char **v) { (void)v; bump(c); store_bss(c); store_data(c); return g_counter + g_bss[5] + g_data[5]; }
