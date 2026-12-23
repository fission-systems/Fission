// Built with clang 22 and ld.lld 22:
//   clang -target x86_64-linux-gnu -O1 -w -ffreestanding -fno-inline -c typedb_project_x86_64.c
//   ld.lld --unresolved-symbols=ignore-all -shared typedb_project_x86_64.o -o typedb_project_x86_64.so
long g1(void);
int gzclose(char *p) {
    *(long *)(p + 8) = 5;
    return g1();
}
int gzeof(char *p) {
    long s = 0;
    for (long i = 0; i < g1(); i++)
        s += ((long *)p)[i];
    return s;
}
