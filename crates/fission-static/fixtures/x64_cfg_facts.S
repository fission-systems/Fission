/*
 * Control-flow facts fixture for fission-static's integration tests
 * (`tests/integration/fact_coverage_fixtures.rs`). Built into
 * `x64_cfg_facts.elf`, which is checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -nostdlib -static -fuse-ld=lld \
 *     -Wl,--build-id=none -Wl,-e,_start \
 *     -o x64_cfg_facts.elf x64_cfg_facts.S
 *
 * Written in assembly so the expected facts follow from this source alone,
 * not from any decompiler: `classify` has two conditional jumps and one
 * backward unconditional jump (its flow edges), one call to a function that
 * returns (`helper`; a call is never a flow edge) and one call to a function
 * that cannot return (`fatal` has no path to a `ret`; its call site is a
 * noreturn call site). The image has no relocations, so it has no
 * relocation-derived indirect targets. Local `.L` labels do not reach the
 * symbol table, so the only label inside `classify` is its own entry.
 */
        .intel_syntax noprefix
        .text

        .globl  _start
        .type   _start,@function
_start:
        ud2
        .size   _start, .-_start

/* int classify(int x): x < 0 never returns; otherwise the first multiple
 * of 3 that is >= x, plus one. */
        .globl  classify
        .type   classify,@function
classify:
        test    edi, edi
        js      .Lneg
        xor     eax, eax
.Lloop:
        cmp     eax, edi
        jge     .Ldone
        add     eax, 3
        jmp     .Lloop
.Ldone:
        mov     edi, eax
        call    helper
        ret
.Lneg:
        call    fatal
        .size   classify, .-classify

        .globl  helper
        .type   helper,@function
helper:
        lea     eax, [rdi + 1]
        ret
        .size   helper, .-helper

        .globl  fatal
        .type   fatal,@function
fatal:
        pause
        jmp     fatal
        .size   fatal, .-fatal
