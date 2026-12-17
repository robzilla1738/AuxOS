/* AuxOS Release 0 freestanding x86-64 kernel linker layout.
 * Identity-mapped at 32 MiB (0x0200_0000, clear of legacy <1 MiB RAM and OVMF
 * 8..20 MiB firmware volumes) with page-aligned W^X segments, explicit kernel
 * symbol bounds, a 4 KiB stack guard page, and a 64 KiB boot stack.
 */

ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R | X */
    rodata PT_LOAD FLAGS(4); /* R     */
    data   PT_LOAD FLAGS(6); /* R | W */
}

SECTIONS
{
    . = 0x02000000;
    __kernel_start = .;

    .text ALIGN(4096) :
    {
        __text_start = .;
        KEEP(*(.text.boot))
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    } :text

    .rodata ALIGN(4096) :
    {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4096);
        __rodata_end = .;
    } :rodata

    .data ALIGN(4096) :
    {
        __data_start = .;
        *(.data .data.*)
        *(.got .got.*)
        . = ALIGN(4096);
        __data_end = .;
    } :data

    .bss (NOLOAD) : ALIGN(4096)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __bss_end = .;
    } :data

    .stack (NOLOAD) : ALIGN(4096)
    {
        __stack_guard_start = .;
        . += 4096;
        __stack_guard_end = .;
        __stack_bottom = .;
        . += 65536;
        . = ALIGN(4096);
        __stack_top = .;
        __kernel_end = .;
    } :data

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.comment)
        *(.note*)
    }
}
