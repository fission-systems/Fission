/* COMMON symbols (`-fcommon`, the default of gcc before 10 and clang before
 * 11) have no address until the link: their `st_value` is an alignment.
 *
 *   gcc -c -O2 -fno-pic -fcommon -fno-asynchronous-unwind-tables \
 *       common_symbols.c -o x64_common_object.o
 *   i686-linux-gnu-gcc (same flags) -o x86_common_object.o
 *   arm-linux-gnueabihf-gcc (same flags) -o arm_common_object.o
 */
int x;
int y;
int table[16];

void set_all(int v) {
    x = v;
    y = v + 1;
}

void set_element(int i, int v) { table[i] = v; }
