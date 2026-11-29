package main

import (
	"debug/elf"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-binfmt/fwimg/internal/elfgen"
)

func TestNoneDoesNothing(t *testing.T) {
	if err := run([]string{"none"}); err != nil {
		t.Fatal(err)
	}
}

// trunc keeps the inode of an existing output, fresh replaces it: the two
// ways of creating the output that the job compares.
func TestTruncKeepsTheFileAndFreshReplacesIt(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		mode string
		same bool
	}{{"trunc", true}, {"fresh", false}} {
		out := filepath.Join(dir, c.mode)
		if err := os.WriteFile(out, []byte("old content, longer than what follows"), 0o644); err != nil {
			t.Fatal(err)
		}
		// A second name for the old file: it stays the same file as out only
		// when out is written in place.
		link := out + ".link"
		if err := os.Link(out, link); err != nil {
			t.Skipf("hard links: %v", err)
		}
		if err := run([]string{c.mode, "-", out, "7"}); err != nil {
			t.Fatalf("%s: %v", c.mode, err)
		}
		got, err := os.ReadFile(out)
		if err != nil || len(got) != 7 {
			t.Fatalf("%s: output is %d bytes (%v), want 7", c.mode, len(got), err)
		}
		a, _ := os.Stat(out)
		b, _ := os.Stat(link)
		if os.SameFile(a, b) != c.same {
			t.Errorf("%s: output is the old file = %v, want %v", c.mode, os.SameFile(a, b), c.same)
		}
	}
}

func TestDefaultSizeAndNewFile(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []string{"trunc", "fresh"} {
		out := filepath.Join(dir, mode)
		if err := run([]string{mode, "-", out}); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if st, err := os.Stat(out); err != nil || st.Size() != 1024 {
			t.Errorf("%s: stat %v, want 1024 bytes", mode, err)
		}
	}
}

func TestFlatWritesTheImage(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	img := elfgen.Build(elf.EM_AARCH64, 0, []elfgen.Seg{{Paddr: 0x80000, Off: 0x200, Filesz: 4, Memsz: 4, Data: []byte("ABCD")}})
	if err := os.WriteFile(in, img, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"flat", in, out}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != "ABCD" {
		t.Errorf("output = %q, want ABCD", got)
	}
}

func TestRefusals(t *testing.T) {
	dir := t.TempDir()
	notELF, isELF := filepath.Join(dir, "text"), filepath.Join(dir, "elf")
	if err := os.WriteFile(notELF, []byte("not an elf"), 0o644); err != nil {
		t.Fatal(err)
	}
	img := elfgen.Build(elf.EM_AARCH64, 0, []elfgen.Seg{{Paddr: 0x80000, Off: 0x200, Filesz: 4, Memsz: 4, Data: []byte("ABCD")}})
	if err := os.WriteFile(isELF, img, 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	for _, c := range []struct {
		name string
		args []string
		want string // a part of the message: each refusal is told from the others
	}{
		{"no argument", nil, "want: none"},
		{"none with more", []string{"none", "x"}, "want: none"},
		{"too few", []string{"trunc", "-"}, "want: none"},
		{"too many", []string{"trunc", "-", out, "1", "2"}, "want: none"},
		{"unknown mode", []string{"copy", "-", out}, "unknown mode copy"},
		{"size not a number", []string{"trunc", "-", out, "big"}, "N: want a size"},
		{"negative size", []string{"fresh", "-", out, "-1"}, "N: want a size"},
		// A valid ELF: only the size makes this one wrong.
		{"flat with a size", []string{"flat", isELF, out, "4"}, "flat takes no size"},
		{"flat, missing input", []string{"flat", filepath.Join(dir, "absent"), out}, "no such file"},
		{"flat, not an ELF", []string{"flat", notELF, out}, ""},
		{"missing output dir", []string{"trunc", "-", filepath.Join(dir, "absent", "out")}, "no such file"},
		{"missing output dir, fresh", []string{"fresh", "-", filepath.Join(dir, "absent", "out")}, "no such file"},
	} {
		err := run(c.args)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: refused with %q, want a message with %q", c.name, err, c.want)
		}
		if _, statErr := os.Lstat(out); statErr == nil {
			t.Errorf("%s: a refusal left an output", c.name)
			_ = os.Remove(out)
		}
	}
	// A missing input is reported as such, not as a file that is not an ELF.
	if err := run([]string{"flat", filepath.Join(dir, "absent"), out}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing input: %v, want os.ErrNotExist", err)
	}
}

func TestMainExitsOneOnARefusal(t *testing.T) {
	oldExit, oldArgs, oldErr := osExit, os.Args, os.Stderr
	defer func() { osExit, os.Args, os.Stderr = oldExit, oldArgs, oldErr }()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	os.Stderr = null
	code := -1
	osExit = func(c int) { code = c }
	os.Args = []string{"bare", "copy", "-", "x"}
	main()
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	code = -1
	os.Args = []string{"bare", "none"}
	main()
	if code != -1 {
		t.Errorf("none exited with %d", code)
	}
}
