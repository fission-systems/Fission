/* Runtime DLL of the winsnap fixture: it is in the snapshot, and the plugin
 * that is mapped later imports `Mix` from it. Freestanding: no CRT. */
int __stdcall Mix(int x) { return x * 3 + 1; }

int __stdcall DllMain(void *h, unsigned long reason, void *reserved) {
    (void)h; (void)reason; (void)reserved;
    return 1;
}
