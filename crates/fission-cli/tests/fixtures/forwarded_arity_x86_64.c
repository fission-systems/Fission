/* `front` reaches `sink` through tail calls, so the arguments recovered for
 * `front` follow from how many `sink` is declared to take.
 *
 * Built with clang and LLD 22.1.8. The object:
 *   clang --target=x86_64-linux-gnu -O2 -c -ffreestanding \
 *     -fno-asynchronous-unwind-tables forwarded_arity_x86_64.c
 *
 * The stripped executable and the debug companion that declares `sink`:
 *   clang --target=x86_64-linux-gnu -g -gdwarf-4 -O2 -c -ffreestanding \
 *     -fno-asynchronous-unwind-tables -fdebug-compilation-dir=. \
 *     forwarded_arity_x86_64.c -o g.o
 *   ld.lld -e caller --build-id=none g.o -o g.elf
 *   llvm-objcopy --only-keep-debug g.elf forwarded_arity_x86_64.debug
 *   llvm-objcopy --strip-all \
 *     --add-gnu-debuglink=forwarded_arity_x86_64.debug \
 *     g.elf forwarded_arity_x86_64.elf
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
