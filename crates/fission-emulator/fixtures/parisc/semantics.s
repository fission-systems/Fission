; PA-RISC 1.1 semantics and Linux gateway cases. Each OUT appends one word to
; `results`, which is written to stdout; expected.txt is what qemu-hppa prints.
; Rebuild: see README.md.
	.level 1.1

	.macro OUT reg
	stw,ma \reg,4(%r18)
	.endm
	.macro SET reg,value
	ldil L%\value,\reg
	ldo R%\value(\reg),\reg
	.endm
	
	.text
	.globl _start
_start:
	SET %r18,results
	OUT %r25			; argc
	OUT %r23			; rtld_fini, which glibc calls at exit when it is not 0

; nullification set in a delay slot applies to the branch target
	ldi 0,%r20
	b 1f
	comclr,= %r0,%r0,%r0
1:	ldi 1,%r20
	OUT %r20
	ldi 0,%r20
	comb,= %r0,%r0,1f
	comclr,= %r0,%r0,%r0
1:	ldi 1,%r20
	ldo 2(%r20),%r20
	OUT %r20
	ldi 0,%r20			; a delay slot that does not nullify
	ldi 1,%r21
	comb,= %r0,%r0,1f
	comclr,= %r21,%r0,%r0
1:	ldi 1,%r20
	OUT %r20
	ldi 0,%r20			; not taken: the fall-through is nullified
	comb,<> %r0,%r0,1f
	comclr,= %r0,%r0,%r0
	ldi 1,%r20
1:	OUT %r20
	ldi 0,%r20			; so does ftest: the target is nullified
	SET %r19,doubles
	fldds 0(%r19),%fr4
	fcmp,dbl,= %fr4,%fr4
	b 1f
	ftest
1:	ldi 1,%r20
	OUT %r20
	ldi 0,%r20			; and does not with a false condition
	fcmp,dbl,!= %fr4,%fr4
	b 1f
	ftest
1:	ldi 1,%r20
	OUT %r20

; add conditions
	SET %r3,5
	SET %r4,-5
	ldi 0,%r20
	add,= %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,5
	SET %r4,5
	ldi 0,%r20
	add,= %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,0x80000000
	SET %r4,0x80000000
	ldi 0,%r20
	add,< %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,0x7fffffff
	SET %r4,1
	ldi 0,%r20
	add,< %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,-3
	SET %r4,1
	ldi 0,%r20
	add,<= %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,3
	SET %r4,-1
	ldi 0,%r20
	add,<= %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,0xffffffff
	SET %r4,2
	ldi 0,%r20
	add,znv %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,1
	SET %r4,2
	ldi 0,%r20
	add,znv %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,0x7fffffff
	SET %r4,1
	ldi 0,%r20
	add,sv %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,0x40000000
	SET %r4,0
	ldi 0,%r20
	sh1add,sv %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,1
	SET %r4,-4
	ldi 0,%r20
	sh2add,= %r3,%r4,%r5
	ldi 1,%r20
	OUT %r20
	SET %r3,0x80000000
	ldi 0,%r20
	addib,=,n 1,%r3,1f
	ldi 1,%r20
1:	OUT %r20
	OUT %r3
	SET %r3,0xffffffff		; addib,= with a true condition
	ldi 0,%r20
	addib,= 1,%r3,1f
	nop
	ldi 1,%r20
1:	OUT %r20

; signed overflow of an immediate subtract
	SET %r3,0x80000000
	ldi 0,%r20
	comiclr,sv 1,%r3,%r0
	ldi 1,%r20
	OUT %r20
	ldi 0,%r20
	subi,sv 1,%r3,%r5
	ldi 1,%r20
	OUT %r20
	ldi 0,%r20
	comib,sv 1,%r3,1f
	nop
	ldi 1,%r20
1:	OUT %r20

; the destination aliases a source
	ldi 1,%r3
	ldi 2,%r4
	ldi 0,%r20
	sub,< %r3,%r4,%r3
	ldi 1,%r20
	OUT %r20
	OUT %r3
	ldi 5,%r3
	ldi -5,%r4
	ldi 0,%r20
	add,= %r3,%r4,%r3
	ldi 1,%r20
	OUT %r20

; carry and borrow through add,c and sub,b
	SET %r3,0xffffffff
	add %r3,%r3,%r0			; sets the carry
	add,c %r3,%r0,%r5
	addc %r0,%r0,%r6
	OUT %r5
	OUT %r6
	sub %r0,%r3,%r0			; borrows
	subb %r3,%r3,%r5
	addc %r0,%r0,%r6
	OUT %r5
	OUT %r6
	sub %r0,%r3,%r0
	ldi 0,%r20
	subb,= %r3,%r3,%r5
	ldi 1,%r20
	OUT %r20
	sub %r0,%r3,%r0
	ldi 0,%r20
	subb,<< %r0,%r0,%r5
	ldi 1,%r20
	OUT %r20

; divide step with a zero divisor
	ldi 7,%r3
	sub %r0,%r0,%r0			; carry set (no borrow)
	ds %r0,%r0,%r0			; PSW[V] for the step below
	ds %r3,%r0,%r5
	addc %r0,%r0,%r6
	OUT %r5
	OUT %r6
	ds %r3,%r0,%r5
	addc %r0,%r0,%r6
	OUT %r5
	OUT %r6

; movib moves its own immediate
	movib,tr -3,%r20,1f
	nop
1:	OUT %r20

; a write to r0 is discarded, its condition is not
	ldi 6,%r25
	ldi 9,%r1
	ldi 0,%r20
	and,= %r25,%r1,%r0
	ldi 1,%r20
	OUT %r20
	ldo 5(%r0),%r0
	copy %r0,%r20
	OUT %r20

; store bytes
	SET %r19,bytes
	SET %r3,0x12345678
	stby,b %r3,1(%r19)
	stby,b %r3,6(%r19)
	stby,e %r3,11(%r19)
	stby,e %r3,13(%r19)
	ldo 16(%r19),%r24
	stby,e %r3,0(%r24)
	ldw 0(%r19),%r20
	OUT %r20
	ldw 4(%r19),%r20
	OUT %r20
	ldw 8(%r19),%r20
	OUT %r20
	ldw 12(%r19),%r20
	OUT %r20
	ldw 0(%r24),%r20
	OUT %r20

; floating-point loads and stores modify the base once
	SET %r19,words
	SET %r21,scratch
	copy %r19,%r22
	fldws,ma 4(%r22),%fr4
	OUT %r22
	fstws,ma %fr4,4(%r21)
	fldds,ma 8(%r22),%fr5
	OUT %r22
	copy %r19,%r22
	ldi 8,%r23
	fldwx,m %r23(%r22),%fr4
	OUT %r22
	fldds,mb 8(%r22),%fr5
	OUT %r22
	SET %r21,scratch
	ldi 1,%r23
	fldd,s %r23(%r19),%fr6		; index scaled by 8
	fstds %fr6,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	fstd,s %fr6,%r23(%r21)
	ldw 8(%r21),%r20
	OUT %r20

; copies and unary operations select by precision
	SET %r19,doubles		; 2.25, -5.0, NaN, -2.0
	SET %r21,scratch
	fldds 0(%r19),%fr4
	fcpy,dbl %fr4,%fr5
	fstds %fr5,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	ldw 4(%r21),%r20
	OUT %r20
	SET %r19,singles		; 2.25f, -5.0f
	fldws 0(%r19),%fr6
	fldws 4(%r19),%fr7
	fsqrt,sgl %fr6,%fr8
	fstws %fr8,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	fabs,sgl %fr7,%fr8
	fstws %fr8,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	fcpy,sgl %fr7,%fr9
	fstws %fr9,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20

; fixed-point conversions take source and destination widths
	SET %r19,doubles
	fldds 8(%r19),%fr4		; -5.0
	fcnvfxt,dbl,dbl %fr4,%fr5
	fstds %fr5,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	ldw 4(%r21),%r20
	OUT %r20
	fcnvfx,dbl,sgl %fr4,%fr5
	fstws %fr5,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	fcnvfxt,sgl,dbl %fr7,%fr5	; -5.0f
	fstds %fr5,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	ldw 4(%r21),%r20
	OUT %r20
	ldo 32(%r19),%r19
	fldds 0(%r19),%fr4		; 805306367.999999999
	fcnvfxt,dbl,sgl %fr4,%fr5
	fstws %fr5,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20

; conversions from a right-half register to a double and back
	SET %r19,singles		; 2.25f, -5.0f
	fldws 4(%r19),%fr22R
	fcnvxf,sgl,dbl %fr22R,%fr23	; the integer 0xc0a00000
	fstds %fr23,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	ldw 4(%r21),%r20
	OUT %r20
	fcnvff,sgl,dbl %fr22R,%fr23
	fstds %fr23,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20
	ldw 4(%r21),%r20
	OUT %r20
	fcnvfxt,sgl,dbl %fr22R,%fr23
	fstds %fr23,0(%r21)
	ldw 4(%r21),%r20
	OUT %r20
	SET %r19,doubles
	fldds 8(%r19),%fr23		; -5.0
	fcnvfxt,dbl,sgl %fr23,%fr22R
	fstws %fr22R,0(%r21)
	ldw 0(%r21),%r20
	OUT %r20

; comparisons with an unordered operand
	SET %r19,doubles
	fldds 0(%r19),%fr4		; 2.25
	ldo 16(%r19),%r19
	fldds 0(%r19),%fr5		; NaN
	fcmp,dbl,? %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,!? %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,= %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,?= %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,< %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,?< %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,!>= %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,<> %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,!= %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,!<= %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20
	fcmp,dbl,?>= %fr4,%fr5
	ldi 0,%r20
	ftest
	ldi 1,%r20
	OUT %r20

; 11-bit immediates exclude the trap-on-overflow opcode bit
	SET %r4,0x5
	addio 2,%r4,%r4
	OUT %r4
	SET %r4,0x5
	subio 2,%r4,%r4
	OUT %r4
	SET %r4,0x7ffffc00
	addio 2,%r4,%r4
	OUT %r4
	SET %r4,0x80000400
	subio -2,%r4,%r4
	OUT %r4
	SET %r4,0x5
	addio -2,%r4,%r4
	OUT %r4
	SET %r4,0x5
	addi 1023,%r4,%r4
	OUT %r4
	SET %r4,0x5
	subi -1024,%r4,%r4
	OUT %r4
	SET %r4,5
	addio,= -5,%r4,%r5
	ldi 1,%r20
	add,c %r0,%r0,%r21
	OUT %r5
	OUT %r21
	SET %r4,5
	ldi 0,%r20
	addit,= 2,%r4,%r5
	ldi 1,%r20
	OUT %r5
	OUT %r20

; add,co takes overflow from the whole sum; the destination may alias a source
	SET %r3,0x5
	SET %r4,0x7ffffff0
	SET %r5,-1
	addi 0,%r5,%r0
	addco %r3,%r4,%r3
	add,c %r0,%r0,%r21
	OUT %r3
	OUT %r21
	SET %r3,0x5
	SET %r4,0x7ffffff0
	SET %r5,-1
	addi 0,%r5,%r0
	addco %r3,%r4,%r4
	add,c %r0,%r0,%r21
	OUT %r4
	OUT %r21
	SET %r3,0x5
	SET %r4,0xfffffffe
	SET %r5,-1
	addi 1,%r5,%r0
	addco %r3,%r4,%r3
	add,c %r0,%r0,%r21
	OUT %r3
	OUT %r21
	SET %r3,0xffffffff
	SET %r4,0x7fffffff
	SET %r5,-1
	addi 1,%r5,%r0
	addco %r3,%r4,%r5
	add,c %r0,%r0,%r21
	OUT %r5
	OUT %r21
	SET %r3,0x80000000
	SET %r4,0xffffffff
	SET %r5,-1
	addi 1,%r5,%r0
	addco %r3,%r4,%r3
	add,c %r0,%r0,%r21
	OUT %r3
	OUT %r21

; writes to r0
	ldil L%0x12345000,%r0
	OUT %r0

; unit conditions: one bit per condition, 1 when the next instruction ran
	.macro UNIT op,cc
	sh1add %r21,%r0,%r21
	\op,\cc %r3,%r4,%r5
	ldo 1(%r21),%r21
	.endm
	SET %r3,0x7ffffff0
	SET %r4,0x5
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x0
	SET %r4,0x0
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x8
	SET %r4,0xfffffff7
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x80
	SET %r4,0xffffff7f
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x8000
	SET %r4,0xffff7fff
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x80000000
	SET %r4,0x7fffffff
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x8000000
	SET %r4,0xf7ffffff
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x800000
	SET %r4,0xff7fffff
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x12345678
	SET %r4,0x9abcdef0
	ldi 0,%r21
	UNIT uaddcm,sbz
	UNIT uaddcm,shz
	UNIT uaddcm,sdc
	UNIT uaddcm,sbc
	UNIT uaddcm,shc
	UNIT uaddcm,nbz
	UNIT uaddcm,nhz
	UNIT uaddcm,ndc
	UNIT uaddcm,nbc
	UNIT uaddcm,nhc
	OUT %r21
	OUT %r5
	SET %r3,0x7ffffff0
	SET %r4,0x5
	ldi 0,%r21
	UNIT uxor,sbz
	UNIT uxor,shz
	UNIT uxor,nbz
	UNIT uxor,nhz
	OUT %r21
	OUT %r5
	SET %r3,0x12345678
	SET %r4,0x12005600
	ldi 0,%r21
	UNIT uxor,sbz
	UNIT uxor,shz
	UNIT uxor,nbz
	UNIT uxor,nhz
	OUT %r21
	OUT %r5
	SET %r3,0x8
	SET %r4,0xfffffff7
	ldi 0,%r20
	uaddcm,sdc %r3,%r4,%r3
	ldi 1,%r20
	OUT %r3
	OUT %r20
	SET %r3,0x8
	SET %r4,0xfffffff7
	ldi 0,%r20
	uaddcm,sdc %r3,%r4,%r0
	ldi 1,%r20
	OUT %r0
	OUT %r20
	SET %r3,1
	SET %r4,-1
	uaddcmt,sbc %r3,%r4,%r5
	OUT %r5

; uaddcm,tc tests its result, not the previous destination
	SET %r3,0x11223345
	ldi 0,%r4
	ldi 0,%r5
	uaddcmt,sbz %r3,%r4,%r5
	OUT %r5

; the gateway page: thread pointer and compare-and-swap
	SET %r26,0x1234
	ble 0xe0(%sr2,%r0)
	nop
	mfctl %cr27,%r20
	OUT %r20
	SET %r26,scratch
	ldi 7,%r3
	stw %r3,0(%r26)
	ldi 7,%r25
	ldi 9,%r24
	ble 0xb0(%sr2,%r0)
	ldi 0,%r20
	OUT %r28
	OUT %r21
	SET %r26,scratch
	ldi 7,%r25
	ldi 11,%r24
	ble 0xb0(%sr2,%r0)
	ldi 0,%r20
	OUT %r28
	SET %r26,scratch
	ldw 0(%r26),%r3
	OUT %r3

; write(1, results, r18 - results); exit(3)
	ldi 1,%r26
	SET %r25,results
	sub %r18,%r25,%r24
	ble 0x100(%sr2,%r0)
	ldi 4,%r20
	ldi 3,%r26
	ble 0x100(%sr2,%r0)
	ldi 1,%r20

	.data
	.align 8
doubles:
	.double 2.25, -5.0
	.word 0x7ff40000, 0		; quiet NaN
	.double -2.0, 805306367.999999999
singles:
	.float 2.25, -5.0
words:
	.word 0x01020304, 0x05060708, 0x090a0b0c, 0x0d0e0f10, 0x11121314, 0x15161718
	.align 8
scratch:
	.space 64
bytes:
	.space 32
results:
	.space 1024
