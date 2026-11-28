package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeFIT(t *testing.T, args ...string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "k.fit")
	if _, _, err := runCmd(t, append(append([]string{"-O", "fit", "--time", "1700000000", "-o", out}, args...), simple(t))...); err != nil {
		t.Fatal(err)
	}
	return out
}

// A FIT is mapped for info and verify; with no mapping it is read through
// ParseFITReader, and both say the same.
func TestFITInputMappedAndRead(t *testing.T) {
	old := mapper
	defer func() { mapper = old }()
	for _, args := range [][]string{nil, {"--fit-external"}} {
		fit := makeFIT(t, args...)
		var mapped, read [2]string
		calls := 0
		mapper = func(f *os.File, n int64) ([]byte, func(), error) { calls++; return old(f, n) }
		for i, cmd := range []string{"info", "verify"} {
			var err error
			if mapped[i], _, err = runCmd(t, cmd, fit); err != nil {
				t.Fatal(cmd, err)
			}
		}
		if calls != 2 {
			t.Errorf("mapper called %d times for 2 runs", calls)
		}
		mapper = func(*os.File, int64) ([]byte, func(), error) { return nil, nil, errors.New("no mapping") }
		for i, cmd := range []string{"info", "verify"} {
			var err error
			if read[i], _, err = runCmd(t, cmd, fit); err != nil {
				t.Fatal(cmd, err)
			}
			if read[i] != mapped[i] {
				t.Errorf("%s differs without a mapping:\n%s\n%s", cmd, read[i], mapped[i])
			}
		}
		// Tampered data is found without a mapping too, one image at a time.
		b, _ := os.ReadFile(fit)
		b[strings.LastIndex(string(b), "ABCD")] ^= 1
		bad := filepath.Join(t.TempDir(), "bad.fit")
		if err := os.WriteFile(bad, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if len(args) > 0 {
			if _, _, err := runCmd(t, "verify", bad); err == nil {
				t.Error("a tampered external FIT verified without a mapping")
			}
		}
		// A FIT cut short is refused by both readers.
		if err := os.WriteFile(bad, b[:len(b)-5], 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runCmd(t, "info", bad); err == nil {
			t.Error("a cut FIT was listed without a mapping")
		}
		mapper = old
		if _, _, err := runCmd(t, "info", bad); err == nil {
			t.Error("a cut FIT was listed")
		}
	}
}

// What is not a regular, non-empty file within the limit is not mapped: the
// input is read as it always was and its error is the one it always gave.
func TestFITInputNotMapped(t *testing.T) {
	old, oldMax, oldStat := mapper, maxInput, statFile
	defer func() { mapper, maxInput, statFile = old, oldMax, oldStat }()
	calls := 0
	mapper = func(f *os.File, n int64) ([]byte, func(), error) { calls++; return old(f, n) }
	fit := makeFIT(t)
	st, err := os.Stat(fit)
	if err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty.fit")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		set        func()
		want       string
	}{
		{"missing", filepath.Join(t.TempDir(), "none"), func() {}, "no such file"},
		{"directory", t.TempDir(), func() {}, ""},
		{"empty", empty, func() {}, ""},
		{"over the limit", fit, func() { maxInput = st.Size() - 1 }, "input limit"},
		{"stat fails", fit, func() { statFile = func(*os.File) (os.FileInfo, error) { return nil, os.ErrPermission } }, ""},
	} {
		for _, format := range [][]string{nil, {"-I", "fit"}} {
			maxInput, statFile, calls = oldMax, oldStat, 0
			tc.set()
			_, _, err := runCmd(t, append(append([]string{"info"}, format...), tc.path)...)
			if err == nil {
				t.Errorf("%s %v: no error", tc.name, format)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("%s %v: %v, want %q", tc.name, format, err, tc.want)
			}
			if calls != 0 {
				t.Errorf("%s %v: mapped", tc.name, format)
			}
		}
	}
	// At the limit it is mapped.
	maxInput, statFile, calls = st.Size(), oldStat, 0
	if _, _, err := runCmd(t, "info", fit); err != nil || calls != 1 {
		t.Errorf("at the limit: %v, mapped %d times", err, calls)
	}
	// A non-FIT file is not mapped by withFIT, and -I fit is not forced on it.
	maxInput, calls = oldMax, 0
	if _, _, err := runCmd(t, "info", simple(t)); err != nil || calls != 0 {
		t.Errorf("an ELF: %v, mapped by withFIT %d times", err, calls)
	}
}
