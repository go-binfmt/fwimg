//go:build unix

package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRawFileRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	w, err := openFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := w.Write(nil); n != 0 || err != nil {
		t.Errorf("empty write: %d, %v", n, err)
	}
	if n, err := w.Write([]byte("hello")); n != 5 || err != nil {
		t.Fatalf("write: %d, %v", n, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Size() != 5 {
		t.Fatalf("stat: %v, %v", st, err)
	}
	// O_EXCL on an existing path is the error the caller tests for.
	if _, err := openFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640); !errors.Is(err, fs.ErrExist) {
		t.Errorf("exclusive create over a file: %v", err)
	}
	r, err := openFile(p, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, err := r.Read(buf[:0]); n != 0 || err != nil {
		t.Errorf("empty read: %d, %v", n, err)
	}
	if n, err := r.Read(buf); n != 5 || err != nil || string(buf[:n]) != "hello" {
		t.Errorf("read: %d, %v", n, err)
	}
	if _, err := r.Read(buf); err != io.EOF {
		t.Errorf("read at the end: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	// A closed descriptor: every call reports it, with the os error shape.
	for op, err := range map[string]error{
		"read":  func() error { _, e := r.Read(buf); return e }(),
		"write": func() error { _, e := r.Write(buf); return e }(),
		"close": r.Close(),
	} {
		var pe *os.PathError
		if !errors.As(err, &pe) || pe.Op != op || pe.Path != p {
			t.Errorf("%s on a closed file: %v", op, err)
		}
	}
}

func TestOpenReadErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	f, err := openRead(missing)
	var pe *os.PathError
	if f != nil || !errors.As(err, &pe) || pe.Op != "open" || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: %v, %v", f, err)
	}
	if _, err := openFile(missing, os.O_RDONLY, 0); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("openFile on a missing file: %v", err)
	}
}

// An open interrupted by a signal is made again, as os.OpenFile does.
func TestOpenFdRetriesEINTR(t *testing.T) {
	calls := 0
	old := sysOpen
	sysOpen = func(path string, flag int, perm uint32) (int, error) {
		if calls++; calls == 1 {
			return -1, syscall.EINTR
		}
		return old(path, flag, perm)
	}
	defer func() { sysOpen = old }()
	f, err := openFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil || calls != 2 {
		t.Fatalf("after EINTR: %v, %d calls", err, calls)
	}
	f.Close()
}
