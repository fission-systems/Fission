/* Fission RE-friction target: every string is obfuscated in the image.
 *
 * The passphrase, the success message, the failure message, a decoy and its
 * trap message are stored in two layers: a repeating four-byte XOR key, then a
 * rolling subtract. Only the usage line is in clear. Written for scripts/repipe;
 * not derived from any third-party challenge. */
#include <stdio.h>
#include <string.h>

#include "strobf.inc"

static const unsigned char key[4] = { 0x4b, 0x33, 0x79, 0xd1 };

static void decode(const unsigned char *enc, unsigned n, char *out)
{
    unsigned char roll = 0x5c;
    for (unsigned i = 0; i < n; i++) {
        out[i] = (char)((enc[i] ^ key[i & 3]) - roll);
        roll = (unsigned char)(roll * 5u + 3u);
    }
    out[n] = 0;
}

int main(int argc, char **argv)
{
    char pass[64], decoy[64], msg[64];
    if (argc != 2) {
        puts("usage: strobf <passphrase>");
        return 2;
    }
    decode(enc_decoy, sizeof enc_decoy, decoy);
    if (strcmp(argv[1], decoy) == 0) {
        decode(enc_trap, sizeof enc_trap, msg);
        puts(msg);
        return 3;
    }
    decode(enc_pass, sizeof enc_pass, pass);
    if (strcmp(argv[1], pass) == 0) {
        decode(enc_ok, sizeof enc_ok, msg);
        puts(msg);
        return 0;
    }
    decode(enc_bad, sizeof enc_bad, msg);
    puts(msg);
    return 1;
}
