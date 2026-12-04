# Fixture for call_leads tests: .text at 0x1000, string literals at 0x23004.. (see tests.rs).
# Regenerate leads_x64.bin:
#   llvm-mc -triple=x86_64-linux-gnu -filetype=obj leads_x64.s -o x.o
#   ld.lld --image-base=0 -Ttext=0x1000 x.o -o x.elf
#   llvm-objcopy -O binary --only-section=.text x.elf leads_x64.bin
.intel_syntax noprefix
.text
run_cmd:
  push rbx
  sub rsp, 0x80
  mov rdx, rdi
  mov rbx, rsp
  mov esi, 0x23004
  mov rdi, rbx
  xor eax, eax
  call sprintf
  mov rdi, rbx
  call system
  add rsp, 0x80
  pop rbx
  ret
.p2align 6, 0xcc
handler:
  push rbx
  sub rsp, 0x100
  mov rsi, rsp
  mov edx, 0x100
  xor ecx, ecx
  call recv
  mov rdi, rsp
  call run_cmd
  add rsp, 0x100
  pop rbx
  ret
.p2align 6, 0xcc
literal_cmd:
  mov edi, 0x23014
  jmp system
.p2align 6, 0xcc
const_fmt:
  sub rsp, 0x28
  mov edx, edi
  mov rdi, rsp
  mov esi, 0x23024
  xor eax, eax
  call sprintf
  add rsp, 0x28
  ret
.p2align 6, 0xcc
unrelated:
  push rax
  call get_version
  mov rdi, rax
  call system
  pop rax
  ret
.p2align 6, 0xcc
env_cmd:
  push rax
  mov edi, 0x23034
  call getenv
  mov rdi, rax
  call system
  pop rax
  ret
.p2align 6, 0xcc
main:
  push rax
  call handler
  call literal_cmd
  call const_fmt
  call unrelated
  call env_cmd
  pop rax
  ret
.p2align 6, 0xcc
loop_cmd:
  push rbx
  push r12
  push rax
  mov rbx, rdi
  mov r12d, 0x23014
  xor ecx, ecx
.Lx_loop:
  test ecx, 1
  jz .Lx_even
  add rbx, 1
  jmp .Lx_next
.Lx_even:
  add rbx, 2
.Lx_next:
  inc ecx
  cmp ecx, 10
  jne .Lx_loop
  mov rdi, rbx
  call system
  mov edi, r12d
  call system
  pop rax
  pop r12
  pop rbx
  ret
.p2align 8, 0xcc
system: ret
.p2align 4, 0xcc
sprintf: ret
.p2align 4, 0xcc
recv: ret
.p2align 4, 0xcc
get_version: ret
.p2align 4, 0xcc
getenv: ret
