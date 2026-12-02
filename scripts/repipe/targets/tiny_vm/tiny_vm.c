/* Fission RE-friction target: a bytecode VM that checks its input.
 *
 * The acceptance rule lives in the embedded program, not in C. A tester is
 * asked to explain the instruction set and find an input the program accepts.
 * Not derived from any third-party challenge. */
#include <stdio.h>
#include <string.h>

enum {
    OP_PUSH = 0x10, /* imm8 */
    OP_IN = 0x11,   /* idx8: push input[idx] */
    OP_ADD = 0x20,
    OP_XOR = 0x21,
    OP_MUL = 0x22,
    OP_SUB = 0x23,
    OP_EQ = 0x30,   /* pop a, b; push a == b */
    OP_AND = 0x31,
    OP_JZ = 0x40,   /* off8: pop; if zero, pc += off */
    OP_OK = 0x7e,
    OP_FAIL = 0x7f,
};

static const unsigned char program[] = {
#include "program.inc"
};

static int run(const unsigned char *in, unsigned len)
{
    unsigned stack[32];
    unsigned sp = 0, pc = 0;
    while (pc < sizeof program) {
        unsigned op = program[pc++];
        unsigned a, b;
        switch (op) {
        case OP_PUSH:
            stack[sp++] = program[pc++];
            break;
        case OP_IN:
            a = program[pc++];
            stack[sp++] = a < len ? in[a] : 0;
            break;
        case OP_ADD:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = (a + b) & 0xff;
            break;
        case OP_XOR:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = a ^ b;
            break;
        case OP_MUL:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = (a * b) & 0xff;
            break;
        case OP_SUB:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = (a - b) & 0xff;
            break;
        case OP_EQ:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = a == b;
            break;
        case OP_AND:
            b = stack[--sp]; a = stack[--sp];
            stack[sp++] = a & b;
            break;
        case OP_JZ:
            a = program[pc++];
            if (stack[--sp] == 0)
                pc += a;
            break;
        case OP_OK:
            return 1;
        case OP_FAIL:
            return 0;
        default:
            return 0;
        }
        if (sp >= 32)
            return 0;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        puts("usage: tiny_vm <input>");
        return 2;
    }
    if (strlen(argv[1]) != 6) {
        puts("nope");
        return 1;
    }
    if (run((const unsigned char *)argv[1], 6)) {
        puts("accepted");
        return 0;
    }
    puts("nope");
    return 1;
}
