package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// execWith runs one command line against a root built with or without the
// subcommands and returns what the command printed and returned.
func execWith(sub bool, args []string) (out, errOut, err string) {
	cmd := newRoot(sub)
	var o, e bytes.Buffer
	cmd.SetOut(&o)
	cmd.SetErr(&e)
	cmd.SetArgs(args)
	if x := cmd.Execute(); x != nil {
		err = x.Error()
	}
	return o.String(), e.String(), err
}

// The root without info and verify must behave as the full one on every
// command line that needsSubcommands lets through, and needsSubcommands must
// send everything that could reach them to the full tree.
func TestLazySubcommandsAreInvisibleToAConversion(t *testing.T) {
	in := simple(t)
	dir := t.TempDir()
	lines := [][]string{
		{"--version"},
		{},
		{in},
		{"-o", filepath.Join(dir, "a"), in},
		{"-o", filepath.Join(dir, "b"), "-O", "ihex", in},
		{"-o", filepath.Join(dir, "c"), "-Obinary", in},
		{"--output=" + filepath.Join(dir, "d"), in},
		{"-o", filepath.Join(dir, "e"), in, in},
		{"--nonsense"},
		{"-z"},
		{"-o"},
		{"--uimage-os", "x", "-o", filepath.Join(dir, "f"), in},
		{"-o", filepath.Join(dir, "g"), "-O", "nope", in},
		{"-I", "binary", "-o", filepath.Join(dir, "h"), in},
		{"-o", filepath.Join(dir, "i"), filepath.Join(dir, "missing")},
		{"--", in},
	}
	for _, args := range lines {
		if needsSubcommands(args) {
			continue // a name or a help flag in the line: the full tree, tested elsewhere
		}
		lo, le, lerr := execWith(false, args)
		fo, fe, ferr := execWith(true, args)
		if lo != fo || le != fe || lerr != ferr {
			t.Errorf("%q differs without subcommands:\n lazy  %q %q %q\n full  %q %q %q", args, lo, le, lerr, fo, fe, ferr)
		}
	}
	// The outputs written are the same.
	a, _ := os.ReadFile(filepath.Join(dir, "a"))
	if string(a) != "ABCD" {
		t.Errorf("output = %q", a)
	}
}

func TestNeedsSubcommands(t *testing.T) {
	for _, args := range [][]string{
		{"info", "x"}, {"verify", "x"}, {"help"}, {"help", "info"}, {"completion", "bash"},
		{"--help"}, {"-h"}, {"-oh"}, {"-Ihex"}, {"--help=x"}, {"__complete", "x"},
		{"__completeNoDesc", "x"}, {"-o", "x", "info"}, {"--", "info"},
	} {
		if !needsSubcommands(args) {
			t.Errorf("%q should build the full tree", args)
		}
	}
	for _, args := range [][]string{
		nil, {"--version"}, {"-o", "out.bin", "in.elf"}, {"-O", "srec", "-o", "o", "i"}, {"--no-verify", "-o", "o", "i"},
	} {
		if needsSubcommands(args) {
			t.Errorf("%q should not need the subcommands", args)
		}
	}
}

// The full tree still answers for the subcommands and for help.
func TestFullTreeStillAnswers(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"help", "info"}, {"info", "--help"}, {"verify", "--help"}, {"completion", "bash"}} {
		if !needsSubcommands(args) {
			t.Errorf("%q: not routed to the full tree", args)
		}
		out, _, err := execWith(true, args)
		if err != "" || out == "" {
			t.Errorf("%q: out %d bytes, err %q", args, len(out), err)
		}
	}
}
