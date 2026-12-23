/*
 * A function that leaves early on a call's result, with a shared exit.
 * Built into `guarded_exit_fixture.so`, checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -O1 -g -fno-inline -fPIC -shared \
 *     -fuse-ld=lld -Wl,--build-id=none -o guarded_exit_fixture.so guarded_exit_fixture.c
 *   llvm-objcopy --remove-section=.symtab --remove-section=.strtab guarded_exit_fixture.so
 *
 * `histadd` returns when `line_equal` says the line is already there, and
 * otherwise runs the code after the test. The early returns share one
 * epilogue, and the test of `line_equal`'s result sits inside the `h->n > 0`
 * guard, so the code after the guard is reached from two places. A rewrite of
 * the jumps to the epilogue that dropped the one inside the guard printed the
 * call without testing its result, and `dup_line` ran for a line already
 * there.
 */
struct hist { char *line[32]; int n; };

extern int line_equal(const char *, const char *);
extern char *dup_line(const char *);
extern void drop_line(char *);

void histadd(struct hist *h, const char *s)
{
    if (h == 0 || *s == '\0' || (h->n > 0 && line_equal(h->line[h->n - 1], s) == 0))
        return;
    if (h->n == 32) {
        drop_line(h->line[0]);
        h->n--;
    }
    h->line[h->n] = dup_line(s);
    h->n++;
}
