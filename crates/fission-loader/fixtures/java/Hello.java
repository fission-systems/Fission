public class Hello {
    static int add(int a, int b) { return a + b; }
    static int loop(int n) { int s = 0; for (int i = 0; i < n; i++) s += add(i, 2); return s; }
    public static void main(String[] args) { System.out.println("sum=" + loop(10)); }
}
