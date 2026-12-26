// Fixture of the FKB names test: `fkb_mix` is linked into the program and is
// also in the library that the knowledge base is built from.
//
//   clang-cl --target=x86_64-pc-windows-msvc /c /O2 /GS- /Gy /Brepro fkb_windows_x86_64.c
//   llvm-lib /out:fkb_windows_x86_64.lib fkb_windows_x86_64.obj
//   lld-link /nodefaultlib /entry:mainCRTStartup /subsystem:console /Brepro
//       /out:fkb_windows_x86_64.exe fkb_windows_x86_64.obj

__declspec(noinline) unsigned int fkb_mix(const unsigned char *data,
                                          unsigned int size) {
  volatile unsigned int state[4] = {0x9e3779b9u, 0x243f6a88u, 0xb7e15162u,
                                    0x8aed2a6bu};
  for (unsigned int i = 0; i < size; ++i) {
    state[i & 3] += data[i];
    state[(i + 1) & 3] ^= state[i & 3] << 5;
  }
  return state[0] ^ state[1] ^ state[2] ^ state[3];
}

int mainCRTStartup(void) {
  static const unsigned char input[] = "fission";
  return (int)fkb_mix(input, sizeof input);
}
