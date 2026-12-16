/* One function, three names, the way glibc names its routines (`strlen`,
 * hidden `__GI_strlen`, weak aliases). Loader test:
 * `elf_function_aliases_are_kept_as_loader_symbols`.
 *
 *   clang --target=x86_64-unknown-linux-gnu -c -O1 -fno-asynchronous-unwind-tables \
 *       function_alias.c -o x64_function_alias.o
 *
 * Built with Homebrew clang 22.1.8.
 */
int alias_target(int x) { return x * 3 + 1; }
extern int alias_hidden(int) __attribute__((alias("alias_target"), visibility("hidden")));
extern int alias_weak(int) __attribute__((weak, alias("alias_target")));
static int alias_local(int) __attribute__((alias("alias_target"), used));
