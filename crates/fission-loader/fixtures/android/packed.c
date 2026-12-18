extern int ext_helper(int);
static int f1(int x) { return x + 1; }
static int f2(int x) { return x * 2; }
static int f3(int x) { return x - 3; }
static int f4(int x) { return ext_helper(x); }
int (*table[4])(int) = { f1, f2, f3, f4 };
const char *names[3] = { "one", "two", "three" };
int Java_com_example_Native_call(void *env, void *thiz, int i) { return table[i & 3](i); }
int JNI_OnLoad(void *vm, void *r) { return 0x10006; }
