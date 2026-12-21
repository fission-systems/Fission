/* Source for x64_dyn_open_read_close.elf
 *
 * Rebuild:
 *   zig cc -target x86_64-linux-musl -Os -dynamic -s \
 *     -o fixtures/x64_dyn_open_read_close.elf fixtures/src/open_read_close.c
 */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    const char expected[] = "FILEPASS";
    char buf[sizeof expected] = {0};
    int fd = open("pass.txt", O_RDONLY);
    if (fd < 0) {
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size != (long)sizeof expected - 1) {
        return 2;
    }
    if (lseek(fd, 1, SEEK_SET) != 1 || lseek(fd, 0, SEEK_SET) != 0) {
        return 3;
    }
    if (read(fd, buf, sizeof expected - 1) != (long)sizeof expected - 1) {
        return 4;
    }
    if (close(fd) != 0) {
        return 5;
    }

    for (unsigned i = 0; i < sizeof expected - 1; ++i) {
        if (buf[i] != expected[i]) {
            return 6;
        }
    }
    return 0;
}
