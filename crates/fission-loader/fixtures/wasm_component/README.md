# WebAssembly component fixture

`comp.wat` is assembled with `wasm-tools parse comp.wat -o comp.wasm`
(wasm-tools 1.264.0). It holds two core modules and a nested component that
holds one more. The oracle for the member offsets and sizes is
`wasm-tools objdump comp.wasm`:

```
module     0x0a - 0x3e   52 bytes     -> module0
module     0x40 - 0x75   53 bytes     -> module1
component  0x77 - 0xd1   90 bytes
  module   0x81 - 0xb0   47 bytes     -> component0/module0
```

This is one small file, made by the reference tool, not a corpus of components.
