extern int ext_helper(int);
static int tbl[3] = {1, 2, 3};
int kext_start(int x) { return ext_helper(x) + tbl[x % 3]; }
int kext_stop(int x) { return x; }
