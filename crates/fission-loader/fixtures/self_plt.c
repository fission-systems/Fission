/* Self-PLT fixture: a shared object that calls its own exported function.
 * Without -Bsymbolic the call stays interposable, so it goes through a PLT
 * stub whose JUMP_SLOT names a symbol this same object defines.
 *
 *   clang --target=x86_64-unknown-linux-gnu -O1 -fPIC -fsemantic-interposition \
 *       -shared -nostdlib -fuse-ld=lld -Wl,--hash-style=gnu -Wl,--build-id=none \
 *       self_plt.c -o x64_self_plt.so
 *
 * Built with Homebrew LLVM 22.1.8. `external_helper` is left undefined so
 * the object also has an ordinary import.
 */
extern int external_helper(int);

__attribute__((noinline)) int self_plt_callee(int x) { return x * 3 + 1; }

int self_plt_caller(int x) { return self_plt_callee(x) + external_helper(x); }
