/* A pointer handed down three calls, dereferenced only by the last.
 *
 * `leaf` is the only function that proves its parameter is a pointer.
 * `mid` merely passes it on, so the caller of `mid` learns that only by
 * looking through `mid` to `leaf`: a callee summary that stops at `mid`'s
 * direct callees leaves `top`'s parameter an integer. */
__attribute__((noinline)) void leaf(int *p) { *p = 7; }
__attribute__((noinline)) void mid(int *p) { leaf(p); }
__attribute__((noinline)) void top(int *p) { mid(p); }

void _start(void) {
    int x = 0;
    top(&x);
    for (;;) {
    }
}
