@ Fixture for call_leads tests: .text at 0x1000, string literals at 0x23004.. (see tests.rs).
@ Regenerate leads_arm32.bin:
@   llvm-mc -triple=armv7a-linux-gnueabi -filetype=obj leads_arm32.s -o a.o
@   ld.lld --image-base=0 -Ttext=0x1000 a.o -o a.elf
@   llvm-objcopy -O binary --only-section=.text a.elf leads_arm32.bin
.syntax unified
.arm
.text
run_cmd:
  push {r4, lr}
  sub sp, sp, #0x80
  mov r2, r0
  ldr r1, =0x23004
  mov r4, sp
  mov r0, r4
  bl sprintf
  mov r0, r4
  bl system
  add sp, sp, #0x80
  pop {r4, pc}
  .ltorg
.p2align 6
handler:
  push {r4, lr}
  sub sp, sp, #0x100
  mov r1, sp
  mov r2, #0x100
  mov r3, #0
  bl recv
  mov r0, sp
  bl run_cmd
  add sp, sp, #0x100
  pop {r4, pc}
.p2align 6
literal_cmd:
  movw r0, #0x3014
  movt r0, #0x2
  b system
.p2align 6
const_fmt:
  push {r4, lr}
  sub sp, sp, #0x20
  mov r2, r0
  ldr r1, =0x23024
  mov r0, sp
  bl sprintf
  add sp, sp, #0x20
  pop {r4, pc}
  .ltorg
.p2align 6
unrelated:
  push {r4, lr}
  bl get_version
  bl system
  pop {r4, pc}
.p2align 6
env_cmd:
  push {r4, lr}
  ldr r0, =0x23034
  bl getenv
  bl system
  pop {r4, pc}
  .ltorg
.p2align 6
main:
  push {r4, lr}
  bl handler
  bl literal_cmd
  bl const_fmt
  bl unrelated
  bl env_cmd
  pop {r4, pc}
@ Code no function entry names: reached only through a table in a real
@ binary. Its call must not be credited to `main`.
orphan:
  push {r4, lr}
  movw r0, #0x3014
  movt r0, #0x2
  bl system
  pop {r4, pc}
.p2align 6
loop_cmd:
  push {r4, r5, r6, lr}
  sub sp, sp, #0x40
  mov r4, r0
  movw r5, #0x3014
  movt r5, #0x2
  mov r6, #0
.La_loop:
  tst r6, #1
  beq .La_even
  add r4, r4, #1
  b .La_next
.La_even:
  add r4, r4, #2
  bl get_version
.La_next:
  add r6, r6, #1
  cmp r6, #10
  bne .La_loop
  mov r0, r4
  bl system
  mov r0, r5
  bl system
  mov r0, sp
  bl system
  add sp, sp, #0x40
  pop {r4, r5, r6, pc}
.p2align 8
system: bx lr
.p2align 4
sprintf: bx lr
.p2align 4
recv: bx lr
.p2align 4
get_version: bx lr
.p2align 4
getenv: bx lr
