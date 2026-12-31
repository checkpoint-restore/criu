OUTPUT_ARCH(aarch64)
EXTERN(__export_parasite_head_start)

SECTIONS
{
	.text 0x0 : {
		*(.head.text)
		ASSERT(DEFINED(__export_parasite_head_start),
			"Symbol __export_parasite_head_start is missing");
		*(.text*)
		. = ALIGN(32);
	} =0x00000000

	/*
	 * A separate page-aligned .data lets compel map the parasite as
	 * read-exec and only the data as read-write, instead of RWX.
	 * 64K covers every arm64 page size.
	 */
	.data : ALIGN(0x10000) {
		*(.data*)
		. = ALIGN(32);
		*(.bss*)
		. = ALIGN(32);
	} =0x00000000

	.rodata : {
		*(.rodata*)
		. = ALIGN(32);
		*(.got*)
		. = ALIGN(32);
	} =0x00000000

	.toc : ALIGN(8) {
		*(.toc*)
	}

	.shstrtab : { *(.shstrtab) }
	.strtab   : { *(.strtab) }
	.symtab   : { *(.symtab) }

	/DISCARD/ : {
		*(.debug*)
		*(.comment*)
		*(.note*)
		*(.group*)
		*(.eh_frame*)
		*(*)
	}
}
