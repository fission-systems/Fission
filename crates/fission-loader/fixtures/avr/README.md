# AVR fixtures

`hello.avr` is hand-built from the AVR interrupt-vector and instruction layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0x40 bytes |
| vectors (0x00, 0x02, 0x04, 0x06) | four `RJMP` entries; reset target 0x20 |
| code at 0x20 | `ldi r16, 42; ret` |

The vector words are `0f c0 16 c0 17 c0 18 c0`; `0f c0` is `RJMP` to byte
0x20 from offset 0, and the following three target 0x30/0x34/0x38. The code
bytes `0a e2 08 95` are `ldi r16, 42` and `ret`.

The independent oracle is
`llvm-mc --disassemble --triple=avr -mcpu=atmega328p`: the vector words decode
to `rjmp .+30`, `rjmp .+44`, `rjmp .+46`, `rjmp .+48`, and the code decodes to
`ldi r16, 42`, `ret`. The loader maps the image at address 0 and seeds the
entry at the reset target 0x20.
