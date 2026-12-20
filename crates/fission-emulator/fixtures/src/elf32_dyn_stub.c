/* Link-time-only libc stub for building the x86-32 dynamic fixtures. It is
 * not executed: the emulator resolves `puts` through its HLE procedure. */
int puts(const char *s) { return s ? 0 : 0; }
