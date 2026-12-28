/* `front` reaches `sink` through tail calls, so the arguments recovered for
 * `front` follow from how many `sink` is declared to take.
 *
 * Built with clang 22.1.8:
 *   clang --target=x86_64-linux-gnu -O2 -c -ffreestanding \
 *     -fno-asynchronous-unwind-tables forwarded_arity_x86_64.c
 */
extern volatile long cell;

__attribute__((noinline)) long sink(long a, long b, long c) {
    cell = a;
    return a + 1;
}

__attribute__((noinline)) long mid(long a, long b, long c) {
    cell = 0;
    return sink(a, b, c);
}

__attribute__((noinline)) long front(long a, long b, long c) {
    cell = 1;
    return mid(a, b, c);
}

long caller(long x) {
    long r = front(x, 20, 30);
    cell = r;
    return r + front(r, 2, 3);
}

volatile long cell;
