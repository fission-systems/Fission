/* A freestanding static x86-64 program linked against static_program_lib.c.
 * It is stripped, so no function in it has a name. */
extern unsigned checksum_string(const char *s);
extern void reverse_bytes(char *s, unsigned long n);

static char text[] = "banana bandana";
volatile unsigned sink;

__attribute__((noinline)) int program_only(int x) {
    int s = 0;
    for (int i = 0; i < x; i++)
        s += (i * i) ^ x;
    return s;
}

void _start(void) {
    sink = checksum_string(text);
    reverse_bytes(text, sizeof text - 1);
    sink += (unsigned)program_only((int)(sink & 7));
    for (;;) {
    }
}
