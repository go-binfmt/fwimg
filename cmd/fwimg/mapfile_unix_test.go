//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestMapFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("hello, mapping"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, unmap, err := mapFile(f, 14)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, []byte("hello, mapping")) {
		t.Errorf("mapped %q", b)
	}
	unmap()
	// A descriptor that cannot be read cannot be mapped.
	w, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if b, _, err := mapFile(w, 14); err == nil || b != nil {
		t.Errorf("a write-only descriptor was mapped: %v", err)
	}
}
