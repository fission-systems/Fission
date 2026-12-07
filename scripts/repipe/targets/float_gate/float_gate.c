/* Fission RE-friction target: a decimal parsed into a double and checked with
 * floating-point arithmetic.
 *
 * No libm: only scalar SSE/NEON arithmetic, int/double conversions and
 * compares. Written for scripts/repipe; not derived from any third-party
 * challenge. */
#include <stdio.h>

static int parse(const char *s, double *out)
{
    double v = 0.0, scale = 0.1;
    int digits = 0, frac = 0;
    for (; *s; s++) {
        if (*s == '.' && !frac) {
            frac = 1;
        } else if (*s >= '0' && *s <= '9') {
            if (frac) {
                v += (double)(*s - '0') * scale;
                scale *= 0.1;
            } else {
                v = v * 10.0 + (double)(*s - '0');
            }
            digits++;
        } else {
            return 0;
        }
    }
    *out = v;
    return digits > 0;
}

static double absd(double x)
{
    return x < 0.0 ? -x : x;
}

int main(int argc, char **argv)
{
    double v, f;
    if (argc != 2) {
        puts("usage: float_gate <decimal>");
        return 2;
    }
    if (!parse(argv[1], &v)) {
        puts("not a number");
        return 1;
    }
    f = v * v - 2.5 * v - 37.5;
    if (absd(f) < 0.0005 && (int)(v * 8.0) == 60 && v > 0.0) {
        puts("gate open");
        return 0;
    }
    puts("gate closed");
    return 1;
}
