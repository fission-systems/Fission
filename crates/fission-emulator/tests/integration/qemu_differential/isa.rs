//! What differs between the guests: how a record is loaded and stored, how
//! the program loops and exits, and how QEMU and Fission name the machine.
//!
//! The snippets use one register for the record (`P`), one for the state
//! counter and one for the record's memory (`M`). A case may use the input
//! registers, `M` and the scratch registers its case file lists, no others.

/// Where a single-precision value sits in a 64-bit FP register image.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Single {
    /// Low word, upper word all ones (RISC-V NaN boxing).
    Boxed,
    /// Low word; the architecture leaves the upper word undefined.
    Low,
    /// High word: the even register of a SPARC pair.
    High,
    /// Held in double format (PowerPC).
    AsDouble,
}

pub struct Isa {
    pub name: &'static str,
    pub language: &'static str,
    pub big_endian: bool,
    /// Bytes of an address, and so the ELF class.
    pub word_bytes: usize,
    pub elf_machine: u64,
    pub elf_flags: u64,
    pub triple: &'static str,
    pub attributes: &'static str,
    /// `qemu-<qemu>-static`, and its `-cpu`.
    pub qemu: &'static str,
    pub cpu: &'static str,
    pub cases: &'static str,
    /// Bytes of a state record: 256, and past them the input vectors a
    /// `vector` case has where the record's memory is too small for them.
    pub record: usize,
    /// Fission's name of `P`.
    pub record_register: &'static str,
    /// Directives before the program.
    pub directives: &'static str,
    /// `P = DATA_BASE`.
    pub enter: &'static str,
    /// `counter = {states}`.
    pub count: &'static str,
    /// Record to registers, and back.
    pub load: &'static str,
    pub save: &'static str,
    /// The record's memory to a `vector` case's registers after `load`, and
    /// the result to its first 16 bytes before `save`.
    pub vectors: Option<(&'static str, &'static str)>,
    /// Jump to `{label}`.
    pub jump: &'static str,
    /// `P += 256; if --counter != 0 goto {label}`.
    pub next: &'static str,
    /// `write(1, DATA_BASE, {len64k} << 16); exit(0)`.
    pub exit: &'static str,
    pub single: Single,
}

pub const RISCV64: Isa = Isa {
    name: "riscv64",
    language: "RISCV:LE:64:default",
    big_endian: false,
    word_bytes: 8,
    elf_machine: 243,
    elf_flags: 5,
    triple: "riscv64",
    attributes: "+m,+a,+f,+d,+c,+v,+zba,+zbb,+zbs",
    qemu: "riscv64",
    // The VLEN of the SLEIGH spec's vector registers.
    cpu: "rv64,v=true,vlen=256",
    cases: include_str!("cases/riscv64.txt"),
    record: 256,
    record_register: "s0",
    directives: ".option norelax\n.option norvc",
    enter: "lui s0, 0x20000",
    count: "li s1, {states}",
    load: "ld a0, 0(s0); ld a1, 8(s0); ld a2, 16(s0); ld a3, 24(s0)
           fld fa0, 32(s0); fld fa1, 40(s0); fld fa2, 48(s0)
           addi a4, s0, 64; fsrmi 0",
    save: "sd a0, 128(s0); sd a1, 136(s0); sd a2, 144(s0); sd a3, 152(s0)
           fsd fa0, 160(s0); fsd fa1, 168(s0); fsd fa2, 176(s0)",
    vectors: None,
    jump: "j {label}",
    next: "addi s0, s0, 256; addi s1, s1, -1; bnez s1, {label}",
    exit: "li a0, 1; lui a1, 0x20000; lui a2, {len64k}*16; li a7, 64; ecall
           li a0, 0; li a7, 93; ecall",
    single: Single::Boxed,
};

/// A `vector` case has its operands in registers 2 to 4 and 5, which it writes.
pub const LOONGARCH64: Isa = Isa {
    name: "loongarch64",
    language: "Loongarch:LE:64:lp64d",
    big_endian: false,
    word_bytes: 8,
    elf_machine: 258,
    elf_flags: 0x43,
    triple: "loongarch64",
    attributes: "+d,+lsx,+lasx",
    qemu: "loongarch64",
    cpu: "la464",
    cases: include_str!("cases/loongarch64.txt"),
    record: 256,
    record_register: "s0",
    directives: "",
    enter: "lu12i.w $s0, 0x20000",
    count: "ori $s1, $zero, {states}",
    load: "ld.d $a0, $s0, 0; ld.d $a1, $s0, 8; ld.d $a2, $s0, 16; ld.d $a3, $s0, 24
           fld.d $fa0, $s0, 32; fld.d $fa1, $s0, 40; fld.d $fa2, $s0, 48
           addi.d $a4, $s0, 64; movgr2fcsr $fcsr0, $zero",
    save: "st.d $a0, $s0, 128; st.d $a1, $s0, 136; st.d $a2, $s0, 144; st.d $a3, $s0, 152
           fst.d $fa0, $s0, 160; fst.d $fa1, $s0, 168; fst.d $fa2, $s0, 176",
    // A 256-bit case stores the upper half of its result itself.
    vectors: Some((
        "xvld $xr2, $a4, 0; xvld $xr3, $a4, 32; xvld $xr4, $a4, 16; xvld $xr5, $s0, 0",
        "vst $vr5, $a4, 0",
    )),
    jump: "b {label}",
    next: "addi.d $s0, $s0, 256; addi.d $s1, $s1, -1; bnez $s1, {label}",
    exit: "ori $a0, $zero, 1; lu12i.w $a1, 0x20000; lu12i.w $a2, {len64k}*16
           ori $a7, $zero, 64; syscall 0
           ori $a0, $zero, 0; ori $a7, $zero, 93; syscall 0",
    single: Single::Low,
};

/// LSX and LASX apart from the base instructions: a run holds every record in memory.
pub const LOONGARCH64_LSX: Isa = Isa {
    name: "loongarch64_lsx",
    cases: include_str!("cases/loongarch64_lsx.txt"),
    ..LOONGARCH64
};

pub const LOONGARCH64_LASX: Isa = Isa {
    name: "loongarch64_lasx",
    cases: include_str!("cases/loongarch64_lasx.txt"),
    ..LOONGARCH64
};

/// XER is seeded from, and CR set to, the top bits of the fourth input. The
/// saved XER keeps SO, OV and CA only (OV32 and CA32 are not modelled).
pub const PPC64LE: Isa = Isa {
    name: "ppc64le",
    language: "PowerPC:LE:64:default",
    big_endian: false,
    word_bytes: 8,
    elf_machine: 21,
    elf_flags: 2,
    triple: "powerpc64le",
    attributes: "+altivec,+power8-altivec,+power9-altivec,+crypto",
    qemu: "ppc64le",
    cpu: "power9",
    cases: include_str!("cases/ppc64le.txt"),
    record: 256,
    record_register: "r14",
    directives: "",
    // VSCR.NJ, which Linux sets, would flush denormals.
    enter: "lis 14, 0x2000; vspltisw 0, 0; mtvscr 0",
    count: "li 16, {states}",
    load: "ld 3, 0(14); ld 4, 8(14); ld 5, 16(14); ld 6, 24(14)
           lfd 1, 32(14); lfd 2, 40(14); lfd 3, 48(14)
           addi 15, 14, 64; mtcrf 255, 6; rlwinm 7, 6, 0, 0, 2; mtxer 7",
    save: "std 3, 128(14); std 4, 136(14); std 5, 144(14); std 6, 152(14)
           stfd 1, 160(14); stfd 2, 168(14); stfd 3, 176(14)
           mfcr 7; std 7, 184(14); mfxer 7; rlwinm 7, 7, 0, 0, 2; std 7, 192(14)",
    vectors: Some((
        "li 7, 16; li 8, 32; li 9, 48; lvx 2, 0, 15; lvx 3, 7, 15; lvx 4, 8, 15; lvx 5, 9, 15",
        "stvx 5, 0, 15",
    )),
    jump: "b {label}",
    next: "addi 14, 14, 256; addi 16, 16, -1; cmpdi 16, 0; bne 0, {label}",
    exit: "li 3, 1; lis 4, 0x2000; lis 5, {len64k}; li 0, 4; sc; li 3, 0; li 0, 1; sc",
    single: Single::AsDouble,
};

/// The same instructions on the other byte order; ELF ABI 2, whose entry point
/// is code and not a descriptor.
pub const PPC64: Isa = Isa {
    name: "ppc64",
    language: "PowerPC:BE:64:default",
    big_endian: true,
    triple: "powerpc64",
    qemu: "ppc64",
    ..PPC64LE
};

pub const MIPS64: Isa = Isa {
    name: "mips64",
    language: "MIPS:BE:64:default",
    big_endian: true,
    word_bytes: 8,
    elf_machine: 8,
    elf_flags: 0x8000_0000,
    triple: "mips64",
    attributes: "+mips64r2",
    qemu: "mips64",
    cpu: "MIPS64R2-generic",
    cases: include_str!("cases/mips64.txt"),
    record: 256,
    record_register: "s0",
    directives: ".set noreorder\n.set noat\n.set nomacro",
    enter: "lui $16, 0x2000",
    count: "ori $17, $0, {states}",
    load: "ld $4, 0($16); ld $5, 8($16); ld $6, 16($16); ld $7, 24($16)
           ldc1 $f12, 32($16); ldc1 $f13, 40($16); ldc1 $f14, 48($16)
           daddiu $8, $16, 64; daddu $2, $0, $0; daddu $3, $0, $0
           dmtc1 $0, $f0; ctc1 $0, $31; mthi $0; mtlo $0",
    save: "sd $2, 128($16); sd $3, 136($16); sd $4, 144($16); sd $5, 152($16)
           sdc1 $f0, 160($16); sdc1 $f12, 168($16); sdc1 $f13, 176($16)
           mfhi $9; sd $9, 184($16); mflo $9; sd $9, 192($16)",
    vectors: None,
    jump: "b {label}; nop",
    next: "daddiu $17, $17, -1; bnez $17, {label}; daddiu $16, $16, 256",
    exit: "ori $4, $0, 1; lui $5, 0x2000; lui $6, {len64k}; ori $2, $0, 5001; syscall
           ori $4, $0, 0; ori $2, $0, 5058; syscall",
    single: Single::Low,
};

pub const SPARC64: Isa = Isa {
    name: "sparc64",
    language: "sparc:BE:64:default",
    big_endian: true,
    word_bytes: 8,
    elf_machine: 43,
    elf_flags: 0,
    triple: "sparcv9",
    attributes: "+vis",
    qemu: "sparc64",
    cpu: "",
    cases: include_str!("cases/sparc64.txt"),
    record: 256,
    record_register: "l0",
    directives: "",
    enter: "sethi 0x80000, %l0",
    count: "mov {states}, %l1",
    load: "ldx [%l0], %o0; ldx [%l0+8], %o1; ldx [%l0+16], %o2; ldx [%l0+24], %o3
           ldd [%l0+32], %f0; ldd [%l0+40], %f2; ldd [%l0+48], %f4
           add %l0, 64, %o4; wr %g0, 0, %ccr; wr %g0, 0, %y",
    save: "stx %o0, [%l0+128]; stx %o1, [%l0+136]; stx %o2, [%l0+144]; stx %o3, [%l0+152]
           std %f0, [%l0+160]; std %f2, [%l0+168]; std %f4, [%l0+176]
           rd %ccr, %l2; stx %l2, [%l0+184]; rd %y, %l2; stx %l2, [%l0+192]",
    vectors: None,
    jump: "ba,pt %xcc, {label}; nop",
    next: "subcc %l1, 1, %l1; bne,pt %xcc, {label}; add %l0, 256, %l0",
    exit: "mov 1, %o0; sethi 0x80000, %o1; sethi {len64k}*64, %o2; mov 4, %g1; ta 0x6d
           mov 0, %o0; mov 1, %g1; ta 0x6d",
    single: Single::High,
};

/// The inputs are the register pairs r1:0 to r7:6, and P3:0 gets the low word
/// of the last. A line is a packet. USR.OVF, which every saturating
/// instruction may set, is not compared: the spec does not model it.
pub const HEXAGON: Isa = Isa {
    name: "hexagon",
    language: "Hexagon:LE:32:default",
    big_endian: false,
    word_bytes: 4,
    elf_machine: 164,
    elf_flags: 0x68,
    triple: "hexagon",
    attributes: "+v5,+v55,+v60,+v62,+v65,+v66,+v67,+v68,+audio",
    qemu: "hexagon",
    cpu: "v68",
    cases: include_str!("cases/hexagon.txt"),
    record: 256,
    record_register: "R16",
    directives: "",
    enter: "r16.h = #0x2000; r16.l = #0",
    count: "r17 = #{states}",
    load: "r1:0 = memd(r16+#0); r3:2 = memd(r16+#8)
           r5:4 = memd(r16+#16); r7:6 = memd(r16+#24)
           p3:0 = r6; r8 = add(r16,#64)",
    save: "memd(r16+#128) = r1:0; memd(r16+#136) = r3:2
           memd(r16+#144) = r5:4; memd(r16+#152) = r7:6
           r10 = p3:0; r11 = #0; memd(r16+#184) = r11:10",
    vectors: None,
    jump: "jump {label}",
    next: "r16 = add(r16,#256); r17 = add(r17,#-1); p0 = cmp.eq(r17,#0); if (!p0) jump {label}",
    exit: "r0 = #1; r1.h = #0x2000; r1.l = #0; r2.h = #{len64k}; r2.l = #0; r6 = #64; trap0(#1)
           r0 = #0; r6 = #93; trap0(#1)",
    single: Single::Low,
};

/// HVX with vectors of 128 bytes. The record goes on with v0 to v5, which is
/// also the memory at r8, and v1:0 comes back in its place. q0 to q2 are the
/// low bits of v5's, v3's and v1's bytes.
pub const HEXAGON_HVX: Isa = Isa {
    name: "hexagon_hvx",
    attributes: "+v67,+v68,+v69,+v71,+v73,+hvxv73,+hvx-length128b,+hvx-qfloat,+hvx-ieee-fp",
    cpu: "v73",
    cases: include_str!("cases/hexagon_hvx.txt"),
    record: 1024,
    load: "r1:0 = memd(r16+#0); r3:2 = memd(r16+#8)
           r5:4 = memd(r16+#16); r7:6 = memd(r16+#24)
           p3:0 = r6; r9 = ##0x01010101; r8 = add(r16,#256)
           v0 = vmem(r8+#0); v1 = vmem(r8+#1); v2 = vmem(r8+#2)
           v3 = vmem(r8+#3); v4 = vmem(r8+#4); v5 = vmem(r8+#5)
           q0 = vand(v5,r9); q1 = vand(v3,r9); q2 = vand(v1,r9)
           r9 = #-1; r10 = #384; m0 = r10",
    save: "memd(r16+#128) = r1:0; memd(r16+#136) = r3:2
           memd(r16+#144) = r5:4; r8 = sub(r8,r16); memd(r16+#152) = r9:8
           r10 = p3:0; r11 = #0; memd(r16+#184) = r11:10
           r8 = add(r16,#256); vmem(r8+#0) = v0; vmem(r8+#1) = v1",
    next: "r16 = add(r16,#1024); r17 = add(r17,#-1); p0 = cmp.eq(r17,#0); if (!p0) jump {label}",
    ..HEXAGON
};

/// The condition code of a case comes from the low bits of the fourth input.
pub const S390X: Isa = Isa {
    name: "s390x",
    language: "s390x:BE:64:default",
    big_endian: true,
    word_bytes: 8,
    elf_machine: 22,
    elf_flags: 0,
    triple: "s390x",
    attributes: "+fp-extension,+high-word,+load-store-on-cond,+load-store-on-cond-2,\
                 +distinct-ops,+population-count,+interlocked-access1,+execution-hint,\
                 +load-and-trap,+load-and-zero-rightmost-byte,+miscellaneous-extensions,\
                 +miscellaneous-extensions-2,+miscellaneous-extensions-3,+vector,\
                 +vector-enhancements-1,+vector-enhancements-2",
    qemu: "s390x",
    cpu: "max",
    cases: include_str!("cases/s390x.txt"),
    record: 256,
    record_register: "r12",
    directives: "",
    enter: "llilh %r12, 0x2000",
    count: "lghi %r13, {states}",
    load: "lg %r2, 0(%r12); lg %r3, 8(%r12); lg %r4, 16(%r12); lg %r5, 24(%r12)
           ld %f0, 32(%r12); ld %f2, 40(%r12); ld %f4, 48(%r12)
           la %r6, 64(%r12); lghi %r0, 0; sfpc %r0; tmll %r5, 3",
    save: "lghi %r7, 0; ipm %r7; stg %r7, 184(%r12)
           stg %r2, 128(%r12); stg %r3, 136(%r12); stg %r4, 144(%r12); stg %r5, 152(%r12)
           std %f0, 160(%r12); std %f2, 168(%r12); std %f4, 176(%r12)",
    vectors: Some((
        "vl %v16, 0(%r6); vl %v17, 16(%r6); vl %v18, 32(%r6); vl %v21, 48(%r6)",
        "vst %v21, 0(%r6)",
    )),
    jump: "j {label}",
    next: "aghi %r12, 256; brctg %r13, {label}",
    exit: "lghi %r2, 1; llilh %r3, 0x2000; llilh %r4, {len64k}; svc 4; lghi %r2, 0; svc 1",
    single: Single::High,
};

/// The vector facility apart from the rest: a run holds every record in memory.
pub const S390X_VX: Isa = Isa {
    name: "s390x_vx",
    cases: include_str!("cases/s390x_vx.txt"),
    ..S390X
};

pub const ALL: [&Isa; 12] = [
    &RISCV64,
    &LOONGARCH64,
    &LOONGARCH64_LSX,
    &LOONGARCH64_LASX,
    &PPC64LE,
    &PPC64,
    &MIPS64,
    &SPARC64,
    &HEXAGON,
    &HEXAGON_HVX,
    &S390X,
    &S390X_VX,
];
