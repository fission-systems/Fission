/*
 * Calls of a function named `error`, which glibc defines to exit when its
 * first argument is not zero. Built twice, checked in next to this file:
 *
 *   gcc -O1 -g0 -fPIC -shared -nostartfiles -Wl,--build-id=none,-z,noseparate-code -s \
 *     -o status_exit_fixture.so status_exit_fixture.c
 *   gcc -O1 -g0 -fPIC -shared -nostdlib -Wl,--build-id=none,-z,noseparate-code -s \
 *     -o unversioned_status_exit_fixture.so status_exit_fixture.c
 *
 * The first imports `error@GLIBC_2.2.5`; the second imports an `error` with no
 * version, which may be any library's and may return. The prototype carries no
 * `noreturn`, so the code after each call is in both.
 */
extern void error(int status, int errnum, const char *format, ...);

__attribute__((visibility("hidden"))) int level;

/* The status is a non-zero constant: with glibc nothing runs after it. */
int refuse_negative(int value)
{
    if (value < 0) {
        level = 2;
        error(1, 0, "negative: %d", value);
    }
    return value * 3 + level;
}

/* Zero: `error` prints and returns. */
int warn_negative(int value)
{
    if (value < 0) {
        level = 2;
        error(0, 0, "negative: %d", value);
    }
    return value * 3 + level;
}

/* Only a run knows the status. */
int report(int status, int value)
{
    error(status, 0, "value: %d", value);
    return value * 3 + level;
}
