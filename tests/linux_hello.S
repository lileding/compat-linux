/*
 * Minimal static Linux x86_64 ELF test binary (no libc).
 * Calls Linux uname(63), getpid(39), write(1, ...), exit_group(0).
 */
	.text
	.globl _start
_start:
	subq	$400, %rsp		/* space for struct linux_utsname (390B) */

	/* uname(rsp) -> Linux syscall 63 */
	movq	$63, %rax
	movq	%rsp, %rdi
	syscall
	testq	%rax, %rax
	js	fail

	/* write(1, msg, msg_len) -> Linux syscall 1 */
	movq	$1, %rax
	movq	$1, %rdi
	leaq	msg(%rip), %rsi
	movq	$msg_len, %rdx
	syscall

	/* write(1, uts.sysname, 5) -> "Linux" */
	movq	$1, %rax
	movq	$1, %rdi
	movq	%rsp, %rsi
	movq	$5, %rdx
	syscall

	/* write(1, nl, 1) */
	movq	$1, %rax
	movq	$1, %rdi
	leaq	nl(%rip), %rsi
	movq	$1, %rdx
	syscall

	/* exit_group(0) -> Linux syscall 231 */
	movq	$231, %rax
	xorq	%rdi, %rdi
	syscall

fail:
	movq	$231, %rax
	movq	$1, %rdi
	syscall

	.section .rodata
msg:
	.ascii "[linux_hello] running under Linux ABI: sysname="
	.set msg_len, . - msg
nl:
	.ascii "\n"
