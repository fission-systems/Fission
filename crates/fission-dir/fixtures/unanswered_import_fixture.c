/*
 * Functions that call imports no emulator stub answers.
 * Built into `unanswered_import_fixture.so`, checked in next to this file:
 *
 *   gcc -O2 -fPIC -shared -nostdlib -fcf-protection=none -Wl,--build-id=none \
 *     -Wl,--hash-style=gnu -s -o unanswered_import_fixture.so unanswered_import_fixture.c
 *
 * `ignored` returns the same whatever the import does with its argument. The
 * others return something the import decides: its integer result, a test of
 * it, its floating-point result, or what it stored through a pointer.
 */
extern void note(int);
extern int status(void);
extern double ratio(void);
extern void fill(int *);

int ignored(int n)
{
    note(n);
    return n * 3;
}

int used(int n)
{
    return n + status();
}

int guarded(int n)
{
    if (status() < 0)
        return n + 1;
    return n;
}

int converted(int n)
{
    return n + (int)ratio();
}

int filled(int n)
{
    int slot[4];
    slot[0] = n;
    fill(slot);
    return slot[0];
}
