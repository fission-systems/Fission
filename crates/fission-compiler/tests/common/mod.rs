//! Shared corpus: `switch`, `do`/`while`, `sizeof`, function pointers, ABI and
//! memory shapes. Every execution path (P-code interpreter, LLVM IR, native)
//! runs the same cases; expected values come from `clang -O0` and `-O2` on the
//! same source.

pub const CONTROL_CORPUS: &str = r#"
int sw_basic(int x) {
    int r = 0;
    switch (x) {
    case 0: r = 10; break;
    case 1:
    case 2: r = 20; break;
    case 3: r = 30;
    case 4: r += 1; break;
    case -5: return -50;
    default: r = 99;
    }
    return r;
}

int sw_no_default(int x) {
    int r = 7;
    switch (x) {
    case 1: r = 1; break;
    case 100: r = 2; break;
    }
    return r;
}

int sw_all_return(int x) {
    switch (x) {
    case 0: return 5;
    default: return 6;
    }
}

int sw_in_loop(int n) {
    int acc = 0;
    for (int i = 0; i < n; i += 1) {
        switch (i % 3) {
        case 0: continue;
        case 1: { int ten = 10; acc += ten; break; }
        default: acc += 1;
        }
        acc += 100;
    }
    return acc;
}

int sw_narrow(int x) {
    int8_t c = (int8_t)x;
    switch (c) {
    case -1: return 1;
    case 127: return 2;
    case sizeof(int): return 3;
    default: return 0;
    }
}

int sw_nested(int a, int b) {
    switch (a) {
    case 1:
        switch (b) {
        case 1: return 11;
        default: break;
        }
        return 10;
    case 2: return 20;
    }
    return 0;
}

int dw_sum(int n) {
    int s = 0;
    int i = 0;
    do {
        s += i;
        i += 1;
    } while (i < n);
    return s;
}

int dw_break_continue(int n) {
    int i = 0;
    int s = 0;
    do {
        i += 1;
        if (i == 3) continue;
        if (i == 8) break;
        s += i;
    } while (i < n);
    return s;
}

struct Packet {
    uint8_t tag;
    int len;
    uint16_t flags;
    int64_t ts;
};

uint64_t size_types(void) {
    return sizeof(char) + sizeof(short) * 10 + sizeof(int) * 100 + sizeof(long) * 1000
        + sizeof(void *) * 10000 + sizeof(struct Packet) * 100000;
}

uint64_t size_exprs(void) {
    int nums[10];
    char c = 1;
    int *ip = NULL;
    struct Packet pk[3];
    struct Packet *pp = NULL;
    return sizeof(nums) + sizeof nums / sizeof nums[0] * 1000 + sizeof(c + c) * 100000
        + sizeof c * 1000000 + sizeof(*ip) * 10000000 + sizeof(pk) * 100000000
        + sizeof(pp->ts) * 100000000000 + sizeof(pk[0].tag) * 10000000000000;
}

uint64_t size_unevaluated(void) {
    int x = 5;
    uint64_t n = sizeof(x += 10);
    return n * 100 + x;
}

int add2(int a, int b) { return a + b; }
int sub2(int a, int b) { return a - b; }
int mul2(int a, int b) { return a * b; }
int inc(int x) { return x + 1; }
int apply(int (*op)(int, int), int a, int b) { return op(a, b); }

int fp_basic(int a, int b) {
    int (*f)(int, int) = add2;
    int r = f(a, b);
    f = &sub2;
    r = r * 100 + (*f)(a, b);
    f = *mul2;
    return r * 100 + apply(f, a, b);
}

int fp_table(int i, int a, int b) {
    int (*ops[3])(int, int) = {add2, sub2, mul2};
    return ops[i](a, b);
}

struct Op {
    int (*fn)(int, int);
    int bias;
};

int fp_struct(int k) {
    struct Op ops[2] = {{add2, 5}, {mul2, 7}};
    struct Op *p = &ops[k];
    return p->fn(3, 4) * 1000 + p->bias * 100 + ops[k].fn(2, 3);
}

int (*g_op)(int, int) = sub2;
int (*g_table[4])(int, int) = {add2, NULL, mul2};
struct Op g_ops[2] = {{sub2, 1}, {mul2, 2}};

int fp_global(int i, int a, int b) {
    if (g_table[i] == NULL) {
        return g_op(a, b);
    }
    return g_table[i](a, b);
}

int fp_global_struct(int k) {
    return g_ops[k].fn(9, 4) * 10 + g_ops[k].bias;
}

int fp_select(int c, int a) {
    int (*f)(int, int) = c ? add2 : mul2;
    if (f != add2) {
        return f(a, a) + 1;
    }
    return f(a, a);
}

int twice(int (*g)(int), int x) { return g(g(x)); }

int fp_higher(int x) {
    int (*h)(int (*)(int), int) = twice;
    return h(inc, x);
}

int fp_ptrptr(int a) {
    int (*f)(int) = inc;
    int (**pf)(int) = &f;
    return (*pf)(a) * 100 + (**pf)(a + 1);
}

void bump(int *p) { *p += 1; }

int fp_void(int x) {
    void (*cb)(int *) = bump;
    cb(&x);
    (*cb)(&x);
    return x;
}

int fp_fact(int n) {
    int (*self)(int) = fp_fact;
    if (n <= 1) {
        return 1;
    }
    return n * self(n - 1);
}

int fp_size(void) { return (int)(sizeof(int (*)(int)) * 1000 + sizeof(g_table) * 10 + sizeof(struct Op)); }

int many(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7, int a8, int a9) {
    return a0 + a1 * 2 + a2 * 3 + a3 * 4 + a4 * 5 + a5 * 6 + a6 * 7 + a7 * 8 + a8 * 9 + a9 * 10;
}

int call_many(int x) {
    return many(x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, x + 7, x + 8, x + 9);
}

int call_many_ptr(int x) {
    int (*f)(int, int, int, int, int, int, int, int, int, int) = many;
    return f(x + 9, x + 8, x + 7, x + 6, x + 5, x + 4, x + 3, x + 2, x + 1, x);
}

uint32_t u32_wrap(uint32_t a, uint32_t b) { return (a + b) * 3u; }
uint32_t u32_div(uint32_t a, uint32_t b) { return a / b * 1000u + a % b; }
int64_t i64_ops(int64_t a, int64_t b) { return (a * b) / (b + 1) % 1000 - (a >> 3) + (b << 5); }
uint64_t u64_div(uint64_t a, uint64_t b) { return a / b * 3 + a % b; }
int sdivrem(int a, int b) { return a / b * 1000 + a % b; }
int64_t s64_divrem(int64_t a, int64_t b) { return a / b * 100000 + a % b; }

int narrow_mem(int x) {
    uint8_t b[4];
    int16_t h[2];
    b[0] = (uint8_t)x;
    b[1] = (uint8_t)(x >> 8);
    h[0] = (int16_t)x;
    h[1] = -2;
    int8_t s = (int8_t)x;
    return b[0] + b[1] * 1000 + h[0] + h[1] + s * 7;
}

int big_frame(int i) {
    int big[1200];
    for (int k = 0; k < 1200; k += 1) {
        big[k] = k * 3;
    }
    return big[i] + big[1199];
}

int if_shapes(int a, int b) {
    int r = 0;
    if (a) if (b) r = 1; else r = 2;
    if (a) do { r += 10; } while (r < 30); else r += 100;
    if (b) switch (a) { case 1: r += 1000; break; } else r += 2000;
    return r;
}

int paren_deref(int x) {
    int *p = &x;
    return (*p + 1) * 2 + (*p) - (*&x);
}

/* comparison and logical results are `int`, not `bool` */
int sizeof_operator_results(int x) {
    uint8_t c = 1;
    return (int)(sizeof !c + sizeof(c == 1) * 10 + sizeof(x && c) * 100 +
                 sizeof(x || c) * 1000 + sizeof(c < x) * 10000 + sizeof(c) * 100000) + x;
}
"#;

/// `(function, arguments, expected return value as i64)`.
pub const CONTROL_CASES: &[(&str, &[i64], i64)] = &[
    ("sw_basic", &[0], 10),
    ("sw_basic", &[1], 20),
    ("sw_basic", &[2], 20),
    ("sw_basic", &[3], 31),
    ("sw_basic", &[4], 1),
    ("sw_basic", &[-5], -50),
    ("sw_basic", &[77], 99),
    ("sw_no_default", &[1], 1),
    ("sw_no_default", &[100], 2),
    ("sw_no_default", &[3], 7),
    ("sw_all_return", &[0], 5),
    ("sw_all_return", &[9], 6),
    ("sw_in_loop", &[10], 633),
    ("sw_narrow", &[255], 1),
    ("sw_narrow", &[127], 2),
    ("sw_narrow", &[4], 3),
    ("sw_narrow", &[260], 3),
    ("sw_narrow", &[9], 0),
    ("sw_nested", &[1, 1], 11),
    ("sw_nested", &[1, 2], 10),
    ("sw_nested", &[2, 0], 20),
    ("sw_nested", &[3, 0], 0),
    ("dw_sum", &[0], 0),
    ("dw_sum", &[10], 45),
    ("dw_break_continue", &[5], 12),
    ("dw_break_continue", &[20], 25),
    ("size_types", &[], 2_488_421),
    ("size_exprs", &[], 10_807_241_410_040),
    ("size_unevaluated", &[], 405),
    ("fp_basic", &[7, 3], 100_421),
    ("fp_table", &[0, 10, 3], 13),
    ("fp_table", &[1, 10, 3], 7),
    ("fp_table", &[2, 10, 3], 30),
    ("fp_struct", &[0], 7_505),
    ("fp_struct", &[1], 12_706),
    ("fp_global", &[0, 20, 6], 26),
    ("fp_global", &[1, 20, 6], 14),
    ("fp_global", &[2, 20, 6], 120),
    ("fp_global_struct", &[0], 51),
    ("fp_global_struct", &[1], 362),
    ("fp_select", &[1, 6], 12),
    ("fp_select", &[0, 6], 37),
    ("fp_higher", &[40], 42),
    ("fp_ptrptr", &[5], 607),
    ("fp_void", &[40], 42),
    ("fp_fact", &[6], 720),
    ("fp_size", &[], 8_336),
    ("call_many", &[3], 495),
    ("call_many_ptr", &[-4], -55),
    ("u32_wrap", &[4_294_967_290, 10], 12),
    ("u32_div", &[4_294_967_295, 7], 3_681_399_971),
    ("i64_ops", &[123_456_789_012, 345], -15_432_087_103),
    ("i64_ops", &[-98_765_432_100, -7], 12_345_678_339),
    (
        "u64_div",
        &[-446_744_073_709_551_616, 97],
        556_701_030_927_835_100,
    ),
    ("sdivrem", &[-17, 5], -3_002),
    ("sdivrem", &[17, -5], -2_998),
    ("s64_divrem", &[-100_000_000_007, 13], -769_230_769_200_011),
    ("narrow_mem", &[511], 1_757),
    ("narrow_mem", &[-200], 255_246),
    ("big_frame", &[7], 3_618),
    ("if_shapes", &[0, 0], 2_100),
    ("if_shapes", &[0, 1], 100),
    ("if_shapes", &[1, 0], 2_032),
    ("if_shapes", &[1, 1], 1_031),
    ("paren_deref", &[20], 42),
    ("sizeof_operator_results", &[2], 144_446),
];

/// Offsets past every immediate field, branches past RV64's ±4 KiB and stack
/// arguments read across a large frame: the source, with `statements` in the
/// skipped block, and what `outer(3)` returns.
pub fn large_frame_program(statements: i64) -> (String, i64) {
    let mut source = String::from(
        "int64_t big(int64_t a, int b, int c, int d, int e, int f, int g, int h, int i, int64_t j, int8_t k, uint16_t l) {\n\
         int64_t pad[5000]; pad[0] = a; pad[4999] = j; int64_t acc = 0;\n\
         if (b != 0) {\n",
    );
    let mut expected: i64 = 0;
    for n in 0..statements {
        source.push_str(&format!("acc += pad[0] * {n};\n"));
        expected += 3 * n;
    }
    source.push_str(
        "}\nreturn acc + pad[4999] * 1000 + k * 100000 + l + c + d + e + f + g + h + i;\n}\n\
         int64_t outer(int64_t a) { return big(a, 1, 2, 3, 4, 5, 6, 7, 8, 9, -2, 65535); }\n",
    );
    expected += 9 * 1000 - 200_000 + 65_535 + (2..=8).sum::<i64>();
    (source, expected)
}
