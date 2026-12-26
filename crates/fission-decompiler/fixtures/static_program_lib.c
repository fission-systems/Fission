/* The library half of static_program_stripped.elf (see
 * build_static_program_fixture.sh): two objects built from this file, linked
 * through an archive. The second calls into the first, once through a hidden
 * alias. */
#ifdef SECOND_MEMBER
extern unsigned checksum(const unsigned char *p, unsigned long n);
extern int __count_char_internal(const char *s, char c);

unsigned checksum_string(const char *s) {
    unsigned long n = 0;
    while (s[n])
        n++;
    return checksum((const unsigned char *)s, n) ^ (unsigned)__count_char_internal(s, 'a');
}
#else
unsigned checksum(const unsigned char *p, unsigned long n) {
    unsigned h = 2166136261u;
    for (unsigned long i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

int count_char(const char *s, char c) {
    int n = 0;
    for (; *s; s++)
        if (*s == c)
            n++;
    return n;
}
extern int __count_char_internal(const char *s, char c)
    __attribute__((alias("count_char"), visibility("hidden")));

void reverse_bytes(char *s, unsigned long n) {
    for (unsigned long i = 0, j = n ? n - 1 : 0; i < j; i++, j--) {
        char t = s[i];
        s[i] = s[j];
        s[j] = t;
    }
}
#endif
