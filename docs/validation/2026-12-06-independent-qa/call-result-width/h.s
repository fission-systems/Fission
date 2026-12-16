	.text
	.globl h
h:	/* int h(long x): eax = (x & 0xff) ? (int)x : 0, upper rax dirty */
	movabsq $0x5a5a5a5a00000000, %rax
	testb $0xff, %dil
	je 1f
	movl %edi, %ecx
	orq %rcx, %rax
1:	ret
	.section .note.GNU-stack,"",@progbits
