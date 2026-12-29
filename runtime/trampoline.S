/*
 * Host trampoline for SUD (Syscall User Dispatch).
 * Entered with %rdi == %rsp == (struct sud_uframe *) inside a 128 KB
 * MAP_SIZEALIGN host slab. Never touches %fs, %gs, or the guest stack.
 */
	.text
	.globl sud_trampoline
	.type sud_trampoline, @function
sud_trampoline:
	pushq	%rdi			/* save uf pointer */
	subq	$8, %rsp		/* keep 16-byte stack alignment */
	movq	%rdi, %rax
	andq	$-131072, %rax		/* cur_htls() */
	movb	$1, 8(%rax)		/* htls->in_translator = 1 */
	call	sud_handle_syscall
	addq	$8, %rsp
	popq	%r11			/* %r11 = struct sud_uframe *uf */

.Lsud_restore_r11:
	/* Restore guest general-purpose registers (except %rax, %rcx, %r11, %rsp) */
	movq	0x08(%r11), %rdi
	movq	0x10(%r11), %rsi
	movq	0x18(%r11), %rdx
	movq	0x20(%r11), %r10
	movq	0x28(%r11), %r8
	movq	0x30(%r11), %r9
	movq	0x50(%r11), %rbx
	movq	0x58(%r11), %rbp
	movq	0x60(%r11), %r12
	movq	0x68(%r11), %r13
	movq	0x70(%r11), %r14
	movq	0x78(%r11), %r15

	/* Compute cur_htls() BEFORE popfq so guest RFLAGS is preserved */
	movq	%r11, %rcx
	andq	$-131072, %rcx		/* %rcx = cur_htls() */
	pushq	0x40(%r11)		/* save guest RSP on host stack */
	pushq	0x48(%r11)		/* guest RFLAGS */
	popfq				/* restore guest RFLAGS */

	/* None of the following instructions modify RFLAGS */
	movq	0x00(%r11), %rax	/* guest RAX */
	movq	0x38(%r11), %r11	/* guest RIP (syscall clobbers %rcx/%r11) */
	movq	(%rsp), %rsp		/* switch to guest RSP */
	movb	$0, 8(%rcx)		/* htls->in_translator = 0 */
	jmpq	*%r11
	.size sud_trampoline, .-sud_trampoline

/*
 * void sud_resume_uframe(struct sud_uframe *uf) __attribute__((noreturn))
 */
	.globl sud_resume_uframe
	.type sud_resume_uframe, @function
sud_resume_uframe:
	movq	%rdi, %r11
	jmp	.Lsud_restore_r11
	.size sud_resume_uframe, .-sud_resume_uframe

/*
 * void enter_guest(uint64_t entry_rip, uint64_t guest_rsp)
 */
	.globl enter_guest
	.type enter_guest, @function
enter_guest:
	movq	%rsi, %rsp
	xorq	%rax, %rax
	xorq	%rbx, %rbx
	xorq	%rcx, %rcx
	xorq	%rdx, %rdx
	xorq	%rsi, %rsi
	xorq	%r8, %r8
	xorq	%r9, %r9
	xorq	%r10, %r10
	xorq	%r11, %r11
	xorq	%r12, %r12
	xorq	%r13, %r13
	xorq	%r14, %r14
	xorq	%r15, %r15
	xorq	%rbp, %rbp
	jmpq	*%rdi
	.size enter_guest, .-enter_guest
