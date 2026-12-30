/* Three dispatches of gcc 13 in which the index is one step away from the value
   the table load reads. Built with
     gcc -O2 -fPIE -nostdlib -nostartfiles -static-pie -Wl,-e,step,-z,noseparate-code,--build-id=none \
       -o x64_gcc_dispatch_index.elf x64_gcc_dispatch_index.c

   `pick`, at -O0, spills the index and reloads it sign-extended
   (`mov eax,[rbp-4]; cdqe`), so the table load reads the extension.
   `loop`, at -O2, computes the target in the register that holds the index
   (`movslq rax,[table+rax*4]; add rax,table; jmp rax`).
   `report`, at -Os, does the same where two values of the index meet, reads
   the register's low byte elsewhere, and has cases that first clear the
   register for a variadic call (`xor eax,eax`). */
int opt;
__attribute__((noinline, noipa)) int step(int x) { return x - 1; }
__attribute__((noinline, noipa)) int scale(int x) { return x * 5; }

__attribute__((optimize("O0"))) int pick(unsigned char a, int b) {
    switch (a % 11) {
    case 0: return b;
    case 1: return b * 3;
    case 2: return b ^ 5;
    case 3: return b - 9;
    case 4: return a;
    case 5: return a + b;
    }
    return 7;
}

int loop(int n) {
    int c, r = 0;
    while ((c = step(n)) != -1) {
        switch (c) {
        case 97: r += 3; break;
        case 98: opt = r; break;
        case 99: r = scale(r); break;
        case 100: r ^= n; break;
        case 101: r -= 7; break;
        case 103: return r;
        default: opt = 9; break;
        }
    }
    return r;
}

char *name;
__attribute__((noinline, noipa)) int note(int n, ...) { return n + opt; }
__attribute__((noinline, noipa)) char *arg(int n) { return name + n; }

__attribute__((optimize("Os"))) int report(int n, int again) {
    int r = 0;
    char *p = arg(n);
    while (*p == ' ') p++;
    if (*p == '-' && p[1]) r = 1;
    for (;;) {
        unsigned c = again ? step(n) - 97 : step(r) - 90;
        if (c > 6) {
            opt = 9;
            continue;
        }
        switch (c) {
        case 0: note(1, n); break;
        case 1: opt = note(2, r); break;
        case 2: note(3); break;
        case 3: opt = 4; break;
        case 4: r += note(5, n); break;
        case 6: return r;
        }
    }
}
