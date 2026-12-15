#include <stdio.h>
#define NI __attribute__((noinline, used))
NI int parse_int(const char *s) { int sign = 1, v = 0; if (*s == '-') { sign = -1; s++; } while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; } return sign * v; }
int main(int c, char **v) { (void)c; printf("%d %d %d %d\n", parse_int("12"), parse_int("-345"), parse_int("8x"), parse_int(v[0][0]=='.'?"7":"7")); return 0; }
