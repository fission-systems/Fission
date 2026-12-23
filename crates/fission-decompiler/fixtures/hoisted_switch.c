/* A switch inside a loop, for the Rust-Sleigh decode jump-table tests
 * (`pipeline::rust_sleigh::decode` tests). At -O2 the compiler hoists the
 * jump table's address out of the loop, so the block that dispatches reads
 * the table base from a register another block wrote:
 *
 *   x86-64 (PIC): lea rdx,[rip+TABLE] before the loop;
 *                 movsxd r, [rdx + i*4]; add r, rdx; jmp r inside it.
 *   AArch64:      adr/add xT, TABLE before the loop; a byte table
 *                 ldrb w, [xT, i]; add x, BASE, w, lsl #2; br x inside it.
 *
 * Built by build_hoisted_switch_fixtures.sh in this directory.
 */
unsigned route(const unsigned char *s, unsigned n)
{
    unsigned acc = 0x1337;
    for (unsigned i = 0; i < n; i++) {
        switch (s[i] - 'a') {
        case 0: acc += 0x11; break;
        case 1: acc = (acc >> 1) | (acc << 31); break;
        case 2: acc -= i; break;
        case 3: acc ^= i << 8; break;
        case 4: acc ^= 0xa5a5; break;
        case 5: acc *= 3; break;
        case 6: acc ^= 0xff; break;
        case 7: acc = (acc >> 29) | (acc << 3); break;
        case 8: acc = ~acc; break;
        case 9: acc ^= 0x5a; break;
        case 10: acc ^= acc >> 7; break;
        case 11: acc += 0x2000; break;
        case 12: acc += i * 16; break;
        case 13: acc = acc * 5 + 1; break;
        case 14: acc += 0x101; break;
        case 15: acc -= 0x33; break;
        default: acc |= 0x80000000u; break;
        }
    }
    return acc;
}

void _start(void)
{
    for (;;) {
    }
}
