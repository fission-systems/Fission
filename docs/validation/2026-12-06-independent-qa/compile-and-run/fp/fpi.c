int f_scale(int x) { return (int)(x * 1.5); }
int f_avg(int a, int b) { return (int)(((double)a + b) / 2.0); }
int f_round3(int x) { return (int)(x / 3.0 + (x < 0 ? -0.5 : 0.5)); }
int f_cmp(int a, int b) { return (double)a / 7.0 > (double)b / 5.0; }
int f_fconv(int x) { return (int)(float)(x * 1001); }
long long f_ll2d(long long x) { return (long long)(double)x; }
int f_fdiv(int a, int b) { if (b == 0) return 0; return (int)((double)a / b); }
int f_clampf(int x) { float f = x * 0.25f; if (f > 100.f) f = 100.f; if (f < -100.f) f = -100.f; return (int)f; }
int f_poly(int x) { double t = x * 0.001; return (int)(1000 * (t * t * t - 2 * t + 1)); }
int f_sum(int n) { float s = 0; for (int i = 0; i < n; i++) s += 0.1f; return (int)(s * 100); }
unsigned f_u2f(unsigned x) { return (unsigned)((float)(x >> 1) * 0.5f); }
int f_sel(int a, int b) { double x = a * 0.5, y = b * 0.25; return x < y ? a : b; }
int main(void) { return 0; }
