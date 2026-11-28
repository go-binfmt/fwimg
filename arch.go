package fwimg

// archEntry is one row of U-Boot's uimage_arch table (boot/image.c): the
// IH_ARCH_* code (the enum position in include/image.h), the short name mkimage
// writes into a FIT "arch" property, and the long name it prints.
type archEntry struct {
	code        byte
	short, long string
}

// uimageArchTable is boot/image.c's uimage_arch, row for row and in order:
// like U-Boot's get_table_entry, a lookup by code takes the FIRST row, so the
// "powerpc" row is the one mkimage writes for code 7 and "ppc" is an alias that
// only a name lookup reaches. TestArchTableMatchesUBoot reads the vendored copy
// of that table and the IH_ARCH enum and compares both.
var uimageArchTable = []archEntry{
	{0, "invalid", "Invalid ARCH"},
	{1, "alpha", "Alpha"},
	{2, "arm", "ARM"},
	{3, "x86", "Intel x86"},
	{4, "ia64", "IA64"},
	{12, "m68k", "M68K"},
	{14, "microblaze", "MicroBlaze"},
	{5, "mips", "MIPS"},
	{6, "mips64", "MIPS 64 Bit"},
	{15, "nios2", "NIOS II"},
	{7, "powerpc", "PowerPC"},
	{7, "ppc", "PowerPC"},
	{8, "s390", "IBM S390"},
	{9, "sh", "SuperH"},
	{10, "sparc", "SPARC"},
	{11, "sparc64", "SPARC 64 Bit"},
	{16, "blackfin", "Blackfin"},
	{17, "avr32", "AVR32"},
	{20, "nds32", "NDS32"},
	{21, "or1k", "OpenRISC 1000"},
	{19, "sandbox", "Sandbox"},
	{22, "arm64", "AArch64"},
	{23, "arc", "ARC"},
	{24, "x86_64", "AMD x86_64"},
	{25, "xtensa", "Xtensa"},
	{26, "riscv", "RISC-V"},
}

// loongArch is the one architecture here that U-Boot's tables do not have
// (IH_ARCH_COUNT is 27 there): the Linux loongarch uImage code 27, kept as an
// extension so such images can still be written, read and named.
var loongArch = archEntry{ArchLoongArch, "loongarch", "LoongArch"}

// archByCode returns the first row for a code, as U-Boot's get_table_entry does.
func archByCode(code byte) (archEntry, bool) {
	for _, e := range uimageArchTable {
		if e.code == code {
			return e, true
		}
	}
	if code == loongArch.code {
		return loongArch, true
	}
	return archEntry{}, false
}

// FITArchName is the FIT "arch" string mkimage writes for a uImage architecture
// code (the short name of the first uimage_arch row for it), or "" for a code
// U-Boot's table does not hold.
func FITArchName(code byte) string {
	if e, ok := archByCode(code); ok {
		return e.short
	}
	return ""
}

// uimageArchName is the long name `mkimage -l` prints for a code.
func uimageArchName(code byte) string {
	if e, ok := archByCode(code); ok {
		return e.long
	}
	return "Unknown Architecture"
}

// fitArchLong is the long name for a FIT "arch" short name (either spelling of
// PowerPC), or the fallback for a name the table does not hold.
func fitArchLong(short, unknown string) string {
	for _, e := range uimageArchTable {
		if e.short == short {
			return e.long
		}
	}
	if short == loongArch.short {
		return loongArch.long
	}
	return unknown
}
