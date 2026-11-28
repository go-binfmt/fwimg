package fwimg

import (
	"bytes"
	"errors"
	"testing"
)

// countReader counts the bytes ReadAt hands out and remembers the highest
// offset it was asked for.
type countReader struct {
	b     []byte
	bytes int64
	reads int
}

func (c *countReader) ReadAt(p []byte, off int64) (int, error) {
	c.reads++
	n := copy(p, c.b[min(off, int64(len(c.b))):])
	c.bytes += int64(n)
	if n < len(p) {
		return n, errors.New("EOF")
	}
	return n, nil
}

// same reports whether two errors are the same refusal: both nil, or both an
// ErrSyntax or both an ErrRange (the message names the bytes it was given,
// which differ between the readers).
func sameRefusal(a, b error) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || errors.Is(a, ErrSyntax) == errors.Is(b, ErrSyntax) && errors.Is(a, ErrRange) == errors.Is(b, ErrRange)
}

func fitReaderCases(t *testing.T) map[string][]byte {
	cases := map[string][]byte{}
	for name, set := range map[string]func(*FITOptions){
		"embedded":   func(o *FITOptions) {},
		"external":   func(o *FITOptions) { o.External = true },
		"aligned":    func(o *FITOptions) { o.External, o.Align = true, 0x100 },
		"positioned": func(o *FITOptions) { o.External, o.Position, o.HasPosition = true, 0x2001, true },
		"2cells":     func(o *FITOptions) { o.AddressCells = 2 },
	} {
		o := fitCase()
		set(&o)
		b, err := WriteFIT(o)
		if err != nil {
			t.Fatal(name, err)
		}
		cases[name] = b
	}
	return cases
}

// ParseFITReader says what ParseFIT says, for every FIT the writer makes and
// for every prefix of each: the same refusal, the same listing, the same
// verdict of Verify.
func TestParseFITReaderAgreesWithParseFIT(t *testing.T) {
	for name, b := range fitReaderCases(t) {
		for _, n := range append([]int{0, 1, 3, 4, 7, 8, 9, 27, 28, 39, 40, 41, 100}, len(b)-1, len(b)-5, len(b)) {
			if n < 0 || n > len(b) {
				continue
			}
			cut := b[:n]
			want, werr := ParseFIT(cut)
			got, gerr := ParseFITReader(bytes.NewReader(cut), int64(len(cut)))
			if !sameRefusal(werr, gerr) {
				t.Errorf("%s[:%d]: ParseFIT %v, ParseFITReader %v", name, n, werr, gerr)
				continue
			}
			if werr != nil {
				continue
			}
			if w, g := want.Listing(), got.Listing(); w != g {
				t.Errorf("%s[:%d]: listings differ\n%s\n%s", name, n, w, g)
			}
			if w, g := want.Verify(FITVerifyOptions{}), got.Verify(FITVerifyOptions{}); (w == nil) != (g == nil) {
				t.Errorf("%s[:%d]: Verify %v, reader %v", name, n, w, g)
			}
		}
	}
}

// The reader reads the structure and nothing of the external data until Verify
// asks for an image, one image at a time; and a corrupted image is found.
func TestParseFITReaderReadsOnlyTheStructure(t *testing.T) {
	o := fitCase()
	o.External = true
	for i := range o.Images {
		o.Images[i].Data = payloadFor(300_000)
		o.Images[i].Hashes = []FITHash{{Algo: "sha256"}}
	}
	b, err := WriteFIT(o)
	if err != nil {
		t.Fatal(err)
	}
	hdr := binaryTotalSize(b)
	c := &countReader{b: b}
	f, err := ParseFITReader(c, int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if c.bytes > int64(hdr)+8 || c.bytes < int64(hdr) {
		t.Errorf("parse read %d bytes of a %d-byte file, whose structure is %d", c.bytes, len(b), hdr)
	}
	for _, im := range f.Images {
		if im.Data != nil || !im.External || im.Size != 300_000 || im.StoredSize() != 300_000 {
			t.Errorf("image %s: Data %d bytes, External %v, Size %d", im.Name, len(im.Data), im.External, im.Size)
		}
	}
	before := c.bytes
	if err := f.Verify(FITVerifyOptions{}); err != nil {
		t.Fatal(err)
	}
	if got, want := c.bytes-before, int64(len(f.Images))*300_000; got != want {
		t.Errorf("Verify read %d bytes, want the %d of the images", got, want)
	}
	// An image that nothing hashes is not read.
	k := f.Image("kernel-1")
	data, err := f.ReadData(k)
	if err != nil || !bytes.Equal(data, o.Images[0].Data) {
		t.Fatalf("ReadData: %v", err)
	}
	// Corrupt the last byte of the last image: the hash says so.
	bad := bytes.Clone(b)
	bad[len(bad)-1] ^= 0xff
	f, err = ParseFITReader(bytes.NewReader(bad), int64(len(bad)))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Verify(FITVerifyOptions{}); !errors.Is(err, ErrChecksum) {
		t.Errorf("Verify of a corrupted file: %v", err)
	}
	// A file cut inside the data: the structure parses (it refuses data past
	// the end, so it does not), the error is ErrRange.
	cut := b[:len(b)-10]
	if _, err := ParseFITReader(bytes.NewReader(cut), int64(len(cut))); !errors.Is(err, ErrRange) {
		t.Errorf("a file cut inside its data: %v", err)
	}
	// A reader that fails when the data is read.
	f, _ = ParseFITReader(&failDataReader{b: b, ok: int64(hdr) + 8}, int64(len(b)))
	if err := f.Verify(FITVerifyOptions{}); !errors.Is(err, ErrRange) {
		t.Errorf("Verify on a reader that fails: %v", err)
	}
	// ReadData on a FIT with no reader behind it.
	f.src = nil
	if _, err := f.ReadData(f.Image("kernel-1")); !errors.Is(err, ErrSyntax) {
		t.Errorf("ReadData without a file: %v", err)
	}
}

type failDataReader struct {
	b  []byte
	ok int64
}

func (r *failDataReader) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > r.ok {
		return 0, errors.New("disk on fire")
	}
	return copy(p, r.b[off:]), nil
}

func binaryTotalSize(b []byte) uint32 {
	return uint32(b[4])<<24 | uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7])
}

func TestStoredSize(t *testing.T) {
	if got := (&FITImage{Data: []byte{1, 2, 3}, Size: 9}).StoredSize(); got != 3 {
		t.Errorf("with Data: %d", got)
	}
	if got := (&FITImage{Size: 5}).StoredSize(); got != 5 {
		t.Errorf("external: %d", got)
	}
}

func TestParseFITReaderRefusesWhatItCannotRead(t *testing.T) {
	good, err := WriteFIT(fitCase())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFITReader(bytes.NewReader(good), -1); err == nil {
		t.Error("a negative size was accepted")
	}
	// The header cannot be read.
	if _, err := ParseFITReader(&failDataReader{b: good}, int64(len(good))); err == nil || errors.Is(err, ErrSyntax) {
		t.Errorf("a reader that fails at once: %v", err)
	}
	// The file is shorter than it was said to be.
	if _, err := ParseFITReader(bytes.NewReader(good[:4]), int64(len(good))); err == nil {
		t.Error("a file shorter than its size was accepted")
	}
	// The header reads, the structure does not.
	if _, err := ParseFITReader(&failDataReader{b: good, ok: 8}, int64(len(good))); err == nil || errors.Is(err, ErrSyntax) {
		t.Errorf("a reader that fails after the header: %v", err)
	}
	// The structure is shorter than totalsize says.
	if _, err := ParseFITReader(bytes.NewReader(good[:len(good)-1]), int64(len(good))); err == nil {
		t.Error("a file shorter than its totalsize was accepted")
	}
	// A file of fewer than 8 bytes is fdt's to refuse.
	if _, err := ParseFITReader(bytes.NewReader(good[:5]), 5); !errors.Is(err, ErrSyntax) && !errors.Is(err, ErrRange) {
		t.Errorf("a 5-byte file: %v", err)
	}
	// External data with no file behind it.
	f := &FIT{}
	if _, err := f.ReadData(&FITImage{Name: "x", Size: 3}); !errors.Is(err, ErrSyntax) {
		t.Errorf("ReadData without a file: %v", err)
	}
}
