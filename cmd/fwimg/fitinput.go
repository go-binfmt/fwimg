package main

import (
	"fmt"
	"os"

	"github.com/go-binfmt/fwimg"
)

// mapper is replaceable in tests: the fallback below is for systems with no
// mapping, which is not this one.
var mapper = mapFile

// withFIT is `with` for a FIT, which is a tree of images and not one image: it
// does not read the file. The file is mapped, so only the pages of the
// devicetree structure are faulted in (the references, mkimage -l and
// dumpimage -l, read it the same way: go-binfmt/fwimg#33) and verify hashes the
// images in the mapping; where there is no mapping, ParseFITReader reads the
// structure and verify reads one image at a time. handled is false when the
// input is not a FIT file (or cannot be told from here), and the caller reads
// it as it did before, so the error of a bad input is the one it always gave.
func (f *inputFlags) withFIT(input string, fn func(*loaded) error) (handled bool, err error) {
	// A file that does not open is a nil *os.File, whose Stat and Close are
	// errors and no-ops: the one check below refuses it, and the caller reads
	// the input and reports the error as it always did.
	fh, _ := os.Open(input)
	defer fh.Close()
	st, err := statFile(fh)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > maxInput {
		return false, nil
	}
	if f.format == "" {
		var head [8]byte
		n, _ := fh.ReadAt(head[:], 0)
		if fwimg.Detect(head[:n]) != fwimg.FormatFIT {
			return false, nil
		}
	}
	l := &loaded{format: fwimg.FormatFIT, size: int(st.Size())}
	if data, unmap, merr := mapper(fh, st.Size()); merr == nil {
		defer unmap()
		afterMap(input)
		defer mapGuard(&err)()
		l.data = data
		l.fit, err = fwimg.ParseFIT(data)
	} else {
		l.fit, err = fwimg.ParseFITReader(fh, st.Size())
	}
	if err != nil {
		return true, fmt.Errorf("%s: %w", input, err)
	}
	return true, fn(l)
}
