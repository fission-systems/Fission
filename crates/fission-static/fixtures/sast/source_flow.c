#include <stdio.h>
#include <string.h>

void run_command(const char *fmt, char *src) {
    char buf[32];
    strcpy(buf, src);
    fgets(buf, sizeof(buf), stdin);
    printf(fmt);
    system(buf);
}
