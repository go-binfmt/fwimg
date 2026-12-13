package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// #45 names --change-start too: it moves the start address on the user's
// request, and UF2 drops the result just as it drops --entry. All of --entry,
// --set-start, --change-start, --change-addresses and --adjust-vma set or move
// the start address.
func TestUF2ChangeStartWarns(t *testing.T) {
	in := simple(t)
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--change-start", "0x10"},
		{"--change-start", "0"},
		{"--change-addresses", "0x10"},
		{"--adjust-vma", "0x10"},
		{"--entry", "0x80000", "--change-start", "4"},
	} {
		out := filepath.Join(dir, strings.Join(args, "_")+".uf2")
		_, stderr, err := runCmd(t, append(append([]string{"-O", "uf2", "-o", out}, args...), in)...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if !strings.Contains(stderr, "UF2 has no start-address field") {
			t.Errorf("%v: no warning, stderr = %q", args, stderr)
		}
	}
	// Other formats keep the start address or never warned: no UF2 warning.
	for _, format := range []string{"srec", "ihex", "binary", "verilog"} {
		out := filepath.Join(dir, "x."+format)
		_, stderr, err := runCmd(t, "-O", format, "-o", out, "--entry", "0x80010", in)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if strings.Contains(stderr, "UF2") {
			t.Errorf("-O %s: stderr = %q", format, stderr)
		}
	}
}
