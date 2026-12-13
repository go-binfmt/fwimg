package main

import (
	"path/filepath"
	"testing"
)

// The warning names the FINAL start address (after --change-start), not the
// raw --entry the user typed.
func TestUF2WarningPrintsFinalAddress(t *testing.T) {
	in := simple(t)
	dir := t.TempDir()
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"entry moved by change-start": {[]string{"--entry", "0x80000", "--change-start", "4"}, "0x80004"},
		"set-start":                   {[]string{"--set-start", "0x80000"}, "0x80000"},
	} {
		out := filepath.Join(dir, name+".uf2")
		_, stderr, err := runCmd(t, append(append([]string{"-O", "uf2", "-o", out}, c.args...), in)...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := "fwimg: warning: UF2 has no start-address field; start address " + c.want + " is not written\n"
		if stderr != want {
			t.Errorf("%s: stderr = %q, want %q", name, stderr, want)
		}
	}
}
