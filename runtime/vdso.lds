SECTIONS
{
	. = SIZEOF_HEADERS;

	.hash		: { *(.hash) }		:text
	.gnu.hash	: { *(.gnu.hash) }	:text
	.dynsym		: { *(.dynsym) }	:text
	.dynstr		: { *(.dynstr) }	:text
	.gnu.version	: { *(.gnu.version) }	:text
	.gnu.version_d	: { *(.gnu.version_d) }	:text
	.gnu.version_r	: { *(.gnu.version_r) }	:text
	.dynamic	: { *(.dynamic) }	:text :dynamic

	.rodata		: { *(.rodata*) }	:text

	. = ALIGN(16);
	.text		: { *(.text*) }		:text

	. = ALIGN(4096);
	.vdso_data	: { *(.vdso_data*) }	:text

	/DISCARD/ : {
		*(.eh_frame*)
		*(.comment*)
		*(.note*)
		*(.data*)
		*(.bss*)
		*(.got*)
		*(.plt*)
	}
}

PHDRS
{
	text	PT_LOAD FILEHDR PHDRS FLAGS(5); /* PF_R | PF_X */
	dynamic	PT_DYNAMIC FLAGS(4);            /* PF_R */
}
