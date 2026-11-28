package fwimg

import (
	"os"
	"regexp"
	"testing"
)

// TestArchTableMatchesUBoot reads U-Boot's own uimage_arch table and IH_ARCH
// enum (vendored verbatim under testdata/uboot) and checks that our table has
// the same rows in the same order, and that every name function agrees with it.
func TestArchTableMatchesUBoot(t *testing.T) {
	enum, err := os.ReadFile("testdata/uboot/arch-enum.h")
	if err != nil {
		t.Fatal(err)
	}
	table, err := os.ReadFile("testdata/uboot/arch-table.c")
	if err != nil {
		t.Fatal(err)
	}
	// The enum counts up from IH_ARCH_INVALID = 0; a code is the position.
	code := map[string]byte{}
	var next byte
	for _, m := range regexp.MustCompile(`(?m)^\s*(IH_ARCH_[A-Z0-9_]+)\s*(?:=\s*0)?\s*,`).FindAllSubmatch(enum, -1) {
		code[string(m[1])] = next
		next++
	}
	if code["IH_ARCH_I386"] != 3 || code["IH_ARCH_RISCV"] != 26 {
		t.Fatalf("enum parse is off: I386=%d RISCV=%d", code["IH_ARCH_I386"], code["IH_ARCH_RISCV"])
	}
	rows := regexp.MustCompile(`(?m)^\s*\{\s*(IH_ARCH_[A-Z0-9_]+),\s*"([^"]*)",\s*"([^"]*)",\s*\}`).FindAllSubmatch(table, -1)
	if len(rows) != len(uimageArchTable) {
		t.Fatalf("U-Boot has %d rows, we have %d", len(rows), len(uimageArchTable))
	}
	seen := map[byte]bool{}
	for i, r := range rows {
		want := archEntry{code[string(r[1])], string(r[2]), string(r[3])}
		if uimageArchTable[i] != want {
			t.Errorf("row %d: ours %+v, U-Boot %+v", i, uimageArchTable[i], want)
		}
		if !seen[want.code] { // get_table_entry: the first row for a code wins
			seen[want.code] = true
			if got := FITArchName(want.code); got != want.short {
				t.Errorf("FITArchName(%d) = %q, U-Boot writes %q", want.code, got, want.short)
			}
			if got := uimageArchName(want.code); got != want.long {
				t.Errorf("uimageArchName(%d) = %q, U-Boot prints %q", want.code, got, want.long)
			}
		}
		if got := fitArchLong(want.short, "?"); got != want.long {
			t.Errorf("fitArchLong(%q) = %q, want %q", want.short, got, want.long)
		}
	}
	// Codes the table does not hold: NIOS (13) and ST200 (18) are in the enum only.
	for _, c := range []byte{13, 18, 28, 255} {
		if FITArchName(c) != "" || uimageArchName(c) != "Unknown Architecture" {
			t.Errorf("code %d should be unknown", c)
		}
	}
	if fitArchLong("loongarch", "?") != "LoongArch" || uimageArchName(ArchLoongArch) != "LoongArch" || fitArchLong("nope", "?") != "?" {
		t.Error("loongarch long name lost")
	}
	if FITArchName(ArchLoongArch) != "loongarch" {
		t.Error("loongarch extension lost")
	}
}
