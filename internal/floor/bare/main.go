// Command bare is the conversion without a command line library: it reads its
// arguments itself. The write-ab CI job times it next to hello, cobraonly,
// fwimg and objcopy to separate, for a 1 KiB output (go-binfmt/fwimg#33),
// what the Go runtime costs, what the way the output file is created costs on
// the file system it lands on, and what the command line of fwimg costs on
// top of the conversion:
//
//	bare none                 nothing: the runtime, with the fwimg library linked in
//	bare trunc - OUT [N]      N zero bytes (1024) written with os.WriteFile, in place
//	bare fresh - OUT [N]      the same after unlinking OUT, as cmd/fwimg does
//	bare flat IN OUT          IN read, flattened and written as fresh does
//
// It is a control for a measurement, like internal/floor/hello, not a command
// anybody runs: it has no flags and no help.
package main

import (
	"errors"
	"os"
	"strconv"

	"github.com/go-binfmt/fwimg"
)

// osExit is replaceable in tests.
var osExit = os.Exit

func main() {
	if err := run(os.Args[1:]); err != nil {
		os.Stderr.WriteString("bare: " + err.Error() + "\n")
		osExit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && args[0] == "none" {
		return nil
	}
	if len(args) < 3 || len(args) > 4 {
		return errors.New("want: none | trunc - OUT [N] | fresh - OUT [N] | flat IN OUT")
	}
	// Copied into an array: no index below depends on the count check above.
	var a [4]string
	copy(a[:], args)
	mode, in, out := a[0], a[1], a[2]
	n := 1024
	if len(args) == 4 {
		// 31 bits: a size that is an int on every platform, and never negative.
		v, err := strconv.ParseUint(a[3], 10, 31)
		if err != nil {
			return errors.New("N: want a size in bytes, got " + a[3])
		}
		n = int(v)
	}
	switch mode {
	case "trunc":
		return os.WriteFile(out, make([]byte, n), 0o644)
	case "fresh":
		return writeFresh(out, make([]byte, n))
	case "flat":
		if len(args) == 4 {
			return errors.New("flat takes no size")
		}
		b, err := os.ReadFile(in)
		if err != nil {
			return err
		}
		flat, _, err := fwimg.FlattenBytes(b, fwimg.FlattenOptions{})
		if err != nil {
			return err
		}
		return writeFresh(out, flat)
	}
	return errors.New("unknown mode " + mode)
}

// writeFresh unlinks an existing regular file and creates it again, which is
// what writeOutput of cmd/fwimg does, so that the file system sees a new file
// and not a truncation.
func writeFresh(out string, b []byte) error {
	if st, err := os.Lstat(out); err == nil && st.Mode().IsRegular() {
		_ = os.Remove(out)
	}
	return os.WriteFile(out, b, 0o644)
}
