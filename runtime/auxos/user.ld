/* AuxOS PORT unprivileged userspace ELF layout.
 * Base 0x40000000 is the kernel's fixed per-process user image slot; every segment is
 * page-aligned and mapped with the ELF flags (R-X text, R-- rodata, RW- data/BSS).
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
    . = 0x40000000;

    .text ALIGN(4096) :
    {
        __port_text_start = .;
        KEEP(*(.text.boot))
        *(.text .text.*)
        . = ALIGN(4096);
        __port_text_end = .;
    } :text

    .rodata ALIGN(4096) :
    {
        __port_rodata_start = .;
        *(.rodata .rodata.*)
        *(.got .got.*)
        . = ALIGN(4096);
        __port_rodata_end = .;
    } :rodata

    .data ALIGN(4096) :
    {
        __port_data_start = .;
        *(.data .data.*)
        . = ALIGN(4096);
        __port_data_end = .;
    } :data

    .bss (NOLOAD) : ALIGN(4096)
    {
        __port_bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __port_bss_end = .;
    } :data

    /DISCARD/ :
    {
        *(.eh_frame*)
        *(.comment)
        *(.note*)
    }
}
