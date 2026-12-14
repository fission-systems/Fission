// Crackme for the agent demo (docs/assets/demo/remotion/capture-agent.sh).
// The key is not stored in the binary: check_key XORs each input byte with a
// mask that depends on its position, shifts the results into one 64-bit value
// and compares that with a constant. Recovering the key means reading the
// check and inverting it.
#include <stdio.h>

int check_key(const char *key)
{
    unsigned long long acc = 0;
    unsigned n = 0;

    for (; *key != '\0'; key++, n++)
        acc = (acc << 8) | (unsigned char)(*key ^ (0x5a + 13 * n));
    return n == 8 && acc == 0x285402b2fce89bd1ULL;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <key>\n", argv[0]);
        return 2;
    }
    if (check_key(argv[1])) {
        puts("Access granted.");
        return 0;
    }
    puts("Wrong key.");
    return 1;
}
