/* FID build fixture: links fid_library.a; stripped afterwards, so only a FID
 * database can name the library functions in it. `program_only` is not in the
 * library and must stay unnamed. */
extern unsigned fid_checksum_string(const char *s);
extern void fid_reverse(char *s, unsigned long n);

static char text[] = "banana bandana";
volatile unsigned sink;

__attribute__((noinline)) int program_only(int x) {
    int s = 0;
    for (int i = 0; i < x; i++)
        s += (i * i) ^ x;
    return s;
}

void _start(void) {
    sink = fid_checksum_string(text);
    fid_reverse(text, sizeof text - 1);
    sink += (unsigned)program_only((int)(sink & 7));
    for (;;) {
    }
}
