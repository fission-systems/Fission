/* Packed-binary fixture source for Fission's UPX unpacker tests.
 *
 * Written for this repository; built and packed by build.sh. Several small
 * functions with distinct shapes (loop, switch, recursion, string work,
 * table lookups, libc calls) so that a decompile of the packed file can be
 * compared function-by-function with a decompile of the original.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const k_words[] = {"alpha", "bravo", "charlie", "delta", "echo"};

__attribute__((noinline)) int checksum(const unsigned char *buf, size_t len) {
    unsigned int a = 1, b = 0;
    for (size_t i = 0; i < len; i++) {
        a = (a + buf[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (int)((b << 16) | a);
}

__attribute__((noinline)) const char *classify(int value) {
    switch (value % 7) {
    case 0:
        return "zero";
    case 1:
        return "one";
    case 2:
    case 3:
        return "few";
    case 4:
        return "four";
    case 5:
        return "five";
    default:
        return "many";
    }
}

__attribute__((noinline)) long fib(int n) {
    if (n < 2) {
        return n;
    }
    return fib(n - 1) + fib(n - 2);
}

__attribute__((noinline)) int count_vowels(const char *s) {
    int count = 0;
    for (; *s; s++) {
        if (strchr("aeiouAEIOU", *s) != NULL) {
            count++;
        }
    }
    return count;
}

__attribute__((noinline)) void reverse_in_place(char *s) {
    size_t n = strlen(s);
    for (size_t i = 0; i < n / 2; i++) {
        char t = s[i];
        s[i] = s[n - 1 - i];
        s[n - 1 - i] = t;
    }
}

__attribute__((noinline)) int sum_table(const int *table, int count, int stride) {
    int total = 0;
    for (int i = 0; i < count; i += stride) {
        if (table[i] < 0) {
            continue;
        }
        total += table[i] * (i + 1);
    }
    return total;
}

int main(int argc, char **argv) {
    char buffer[64];
    int table[16];
    const char *word = k_words[argc % 5];

    for (int i = 0; i < 16; i++) {
        table[i] = (i * 37 + argc) % 23 - 5;
    }
    snprintf(buffer, sizeof buffer, "%s-%d", word, argc);
    reverse_in_place(buffer);

    printf("%s %s %ld %d %d %d\n", buffer, classify(argc + 3), fib(argc + 10),
           count_vowels(argc > 1 ? argv[1] : word),
           checksum((const unsigned char *)buffer, strlen(buffer)),
           sum_table(table, 16, argc));
    return argc > 3 ? EXIT_FAILURE : EXIT_SUCCESS;
}
