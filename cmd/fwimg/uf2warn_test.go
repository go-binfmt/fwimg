package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// UF2 has no start-address field (#45): an explicit --entry / --set-start is
// reported on stderr, an ELF's own entry is not, and the bytes do not change.
func TestUF2EntryWarning(t *testing.T) {
	in := simple(t) // the ELF's own entry is 0x80004
	dir := t.TempDir()
	build := func(name string, extra ...string) (string, []byte) {
		t.Helper()
		out := filepath.Join(dir, name)
		args := append([]string{"-O", "uf2", "-o", out}, extra...)
		_, stderr, err := runCmd(t, append(args, in)...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, rerr := os.ReadFile(out)
		if rerr != nil {
			t.Fatal(rerr)
		}
		return stderr, b
	}
	plainErr, plain := build("plain.uf2")
	if strings.Contains(plainErr, "start-address") || strings.Contains(plainErr, "warning") {
		t.Errorf("no explicit entry, yet stderr = %q", plainErr)
	}
	for _, flag := range []string{"--entry", "--set-start"} {
		gotErr, got := build(flag+".uf2", flag, "0x80010")
		if want := "fwimg: warning: UF2 has no start-address field; start address 0x80010 is not written\n"; gotErr != want {
			t.Errorf("%s: stderr = %q, want %q", flag, gotErr, want)
		}
		if !bytes.Equal(got, plain) {
			t.Errorf("%s changed the UF2 bytes", flag)
		}
	}
}
