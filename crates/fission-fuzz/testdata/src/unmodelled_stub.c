/* Link-time stand-in for the import hle_miss.S calls; build.sh links
 * against it and does not keep it. Never loaded by the emulator. */
int *fission_fuzz_unmodelled(void) { return 0; }
