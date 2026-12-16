public class Sw {
    static int dense(int x) { switch (x) { case 1: return 10; case 2: return 20; case 3: return 30; case 4: return 40; default: return -1; } }
    static int sparse(int x) { switch (x) { case 7: return 1; case 700: return 2; case 70000: return 3; default: return 0; } }
    static long wide(long a) { return a * 0x123456789abcdefL + 3.5e0 > 1 ? a : -a; }
    static String text(int i) { return i == 0 ? "zero" : "n" + i; }
    static String after(int x) { switch (x) { case 1: x = 5; break; case 2: x = 9; break; case 3: x = 11; break; } return String.valueOf(x); }
}
