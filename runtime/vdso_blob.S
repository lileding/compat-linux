	.section .rodata
	.balign 4096
	.globl vdso_so_start
	.globl vdso_so_end
vdso_so_start:
	.incbin "build/vdso.so"
vdso_so_end:
	.section .note.GNU-stack,"",@progbits
