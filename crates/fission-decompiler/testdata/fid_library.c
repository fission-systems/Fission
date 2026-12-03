/* FID build fixture: a two-member static library (see build_fid_fixtures.sh).
 * The second member calls into the first, so a database built from the
 * archive carries a cross-member relation resolved by symbol name. */
#ifdef SECOND_MEMBER
extern unsigned fid_checksum(const unsigned char *p, unsigned long n);
extern int fid_count_char(const char *s, char c);

unsigned fid_checksum_string(const char *s) {
    unsigned long n = 0;
    while (s[n])
        n++;
    return fid_checksum((const unsigned char *)s, n) ^ (unsigned)fid_count_char(s, 'a');
}
#else
unsigned fid_checksum(const unsigned char *p, unsigned long n) {
    unsigned h = 2166136261u;
    for (unsigned long i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

int fid_count_char(const char *s, char c) {
    int n = 0;
    for (; *s; s++)
        if (*s == c)
            n++;
    return n;
}

void fid_reverse(char *s, unsigned long n) {
    for (unsigned long i = 0, j = n ? n - 1 : 0; i < j; i++, j--) {
        char t = s[i];
        s[i] = s[j];
        s[j] = t;
    }
}
#endif
