extern int ext_fn(int);
extern int ext_data;
static int local_tab[4] = {1,2,3,4};
int g_val = 5;
int (*fp)(int) = ext_fn;
int caller(int x) { return ext_fn(x) + ext_data + local_tab[x & 3] + g_val; }
