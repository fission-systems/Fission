# Source of shared_join_fixture.so: the control flow of a function with two
# arms, each of which tests a pointer and, when it is null, leaves through a
# block of its own that tail-calls a function. Both arms otherwise end in the
# one `return 7` block (.Lzero), which lies between the first arm and its exit
# block in layout order.
#
# Build: clang --target=x86_64-linux-gnu -shared -fuse-ld=lld \
#          -Wl,--build-id=none shared_join_fixture.s -o shared_join_fixture.so
#        llvm-objcopy --remove-section=.symtab --remove-section=.strtab \
#          shared_join_fixture.so
	.text
	.globl	pick
	.type	pick,@function
pick:
	sub	$0x18, %rsp
	cmp	$0x1ffff, %rsi
	ja	.Lsecond
	test	%rdi, %rdi
	je	.Lcold1
	call	first_call@PLT
.Lzero:
	mov	$7, %eax
.Lret:
	add	$0x18, %rsp
	ret
.Lsecond:
	test	$0x100000, %esi
	je	.Lneg
	test	%rdi, %rdi
	je	.Lcold2
	call	second_call@PLT
	jmp	.Lzero
.Lneg:
	mov	$-4, %rax
	jmp	.Lret
.Lcold1:
	add	$0x18, %rsp
	jmp	cold_one@PLT
.Lcold2:
	add	$0x18, %rsp
	jmp	cold_two@PLT
	.size	pick,.-pick
	.section	.note.GNU-stack,"",@progbits
