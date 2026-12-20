package fwimg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/adler32"
	"hash/crc32"
	"math"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"

	"github.com/go-compressions/lzo"
)

// lzoHdr builds an lzop file header by hand with a valid header checksum.
func lzoHdr(version uint16, method byte, flags uint32) []byte {
	var h []byte
	h = binary.BigEndian.AppendUint16(h, version)
	h = binary.BigEndian.AppendUint16(h, 0x20a0)
	h = binary.BigEndian.AppendUint16(h, 0x0940)
	h = append(h, method)
	if version >= lzoMinVersion {
		h = append(h, 5)
	}
	h = binary.BigEndian.AppendUint32(h, flags)
	h = append(h, make([]byte, 8)...) // mode, mtime low
	if version >= lzoMinVersion {
		h = append(h, 0, 0, 0, 0)
	}
	h = append(h, 0) // empty name
	sum := adler32.Checksum(h)
	if flags&lzoFHeaderCRC != 0 {
		sum = crc32.ChecksumIEEE(h)
	}
	h = binary.BigEndian.AppendUint32(h, sum)
	return append(append([]byte{}, lzoMagic...), h...)
}

// lzoStored is a stored block (compressed size equals plain size) with an
// adler32 word.
func lzoStored(data []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	b = binary.BigEndian.AppendUint32(b, uint32(len(data)))
	b = binary.BigEndian.AppendUint32(b, adler32.Checksum(data))
	return append(b, data...)
}

var lzoEnd = []byte{0, 0, 0, 0}

func lzoFile(hdr []byte, parts ...[]byte) []byte {
	return append(append([]byte{}, hdr...), bytes.Join(parts, nil)...)
}

// The writer's file is the shape U-Boot's skip arithmetic expects: a 38-byte
// header (lzo1x_decompress.c:45-76 with version >= 0x0940 and no name) and one
// checksum word per block.
func TestLZO_WriterShape(t *testing.T) {
	p, err := CompressPayload(payloadFor(300000), CompLZO) // two blocks of 256 KiB
	if err != nil {
		t.Fatal(err)
	}
	flags := binary.BigEndian.Uint32(p[9+7+1:])
	if flags&(lzoFAdler32D|lzoFCRC32D) != lzoFAdler32D || flags&(lzoFAdler32C|lzoFCRC32C|lzoFExtra|lzoFFilter|lzoFMultipart) != 0 {
		t.Errorf("flags %#x", flags)
	}
	if !bytes.Equal(p[:9], lzoMagic) || p[9] != 0x10 || p[10] != 0x40 {
		t.Errorf("header % x", p[:12])
	}
	// walk it the way U-Boot does: 38 bytes of header, then blocks of
	// dlen, slen, one checksum word, slen bytes
	off, total := 38, 0
	for {
		d := int(binary.BigEndian.Uint32(p[off:]))
		if d == 0 {
			off += 4
			break
		}
		s := int(binary.BigEndian.Uint32(p[off+4:]))
		if s == 0 || s > d {
			t.Fatalf("block at %d: dlen %d slen %d", off, d, s)
		}
		off += 12 + s
		total += d
	}
	if off != len(p) || total != 300000 {
		t.Errorf("the U-Boot walk ends at %d of %d, %d bytes of content", off, len(p), total)
	}
}

// What U-Boot would ignore or misparse is refused here, each with its own cause.
func TestLZO_RefusalsAreNamed(t *testing.T) {
	data := []byte("hello")
	good := lzoHdr(0x1040, 1, 0x03000001)
	for _, c := range []struct {
		name string
		in   []byte
		want string
	}{
		{"bad magic", append([]byte("\x89LZP"), good[4:]...), "bad magic"},
		{"empty", nil, "bad magic"},
		{"short header", good[:20], "truncated header"},
		{"method 0", lzoFile(lzoHdr(0x1040, 0, 1), lzoStored(data), lzoEnd), "not LZO1X"},
		{"method 4", lzoFile(lzoHdr(0x1040, 4, 1), lzoStored(data), lzoEnd), "not LZO1X"},
		{"no checksum flag", lzoFile(lzoHdr(0x1040, 1, 0), lzoStored(data), lzoEnd), "exactly one checksum"},
		{"both checksum flags", lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D|lzoFCRC32D), lzoStored(data), lzoEnd), "exactly one checksum"},
		{"adler32 of compressed", lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D|lzoFAdler32C), lzoStored(data), lzoEnd), "compressed-data checksum"},
		{"crc32 of compressed", lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D|lzoFCRC32C), lzoStored(data), lzoEnd), "compressed-data checksum"},
		{"extra field", lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D|lzoFExtra), lzoStored(data), lzoEnd), "extra-field"},
		{"filter", lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D|lzoFFilter), lzoStored(data), lzoEnd), "filter"},
		{"multipart", lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D|lzoFMultipart), lzoStored(data), lzoEnd), "multipart"},
		{"header checksum", lzoFile(append(append([]byte{}, good[:len(good)-1]...), good[len(good)-1]^1), lzoStored(data), lzoEnd), "header checksum"},
		{"no terminator", lzoFile(good, lzoStored(data)), "no end-of-file marker"},
		{"bytes after terminator", lzoFile(good, lzoStored(data), lzoEnd, []byte{0}), "follow the end-of-file marker"},
		{"a second file", lzoFile(good, lzoStored(data), lzoEnd, good, lzoEnd), "follow the end-of-file marker"},
		{"slen zero", lzoFile(good, []byte{0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0}, lzoEnd), "declares 0 compressed"},
		{"slen past dlen", lzoFile(good, []byte{0, 0, 0, 5, 0, 0, 0, 9, 0, 0, 0, 0}, []byte("123456789"), lzoEnd), "declares 9 compressed"},
		{"truncated block", lzoFile(good, lzoStored(data)[:15]), "truncated block"},
		{"truncated block header", lzoFile(good, lzoStored(data)[:6]), "truncated block header"},
		{"bad block checksum", lzoFile(good, append(lzoStored(data)[:8:8], 1, 2, 3, 4, 'h', 'e', 'l', 'l', 'o'), lzoEnd), "checksum mismatch"},
		{"expansion past the format's", lzoFile(good, []byte{0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1, 2, 3}, lzoEnd), "cannot come from"},
	} {
		noPanic(t, c.name, func() {
			_, err := DecompressPayload(c.in, CompLZO, 0)
			if !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want ErrSyntax naming %q", c.name, err, c.want)
			}
		})
	}
	// the control: the same good file with none of the faults is read
	if out, err := DecompressPayload(lzoFile(good, lzoStored(data), lzoEnd), CompLZO, 0); err != nil || string(out) != "hello" {
		t.Errorf("control: %q, %v", out, err)
	}
	// crc32 in place of adler32 is a single checksum word as well, and a header
	// without the level byte (version below 0x0940) is skipped as U-Boot does
	crc := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 5), 5), crc32.ChecksumIEEE(data))
	for name, f := range map[string][]byte{
		"crc32 block checksum": lzoFile(lzoHdr(0x1040, 1, lzoFCRC32D), append(crc, data...), lzoEnd),
		"crc32 header":         lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D|lzoFHeaderCRC), lzoStored(data), lzoEnd),
		"old version":          lzoFile(lzoHdr(0x0930, 1, lzoFAdler32D), lzoStored(data), lzoEnd),
	} {
		if out, err := DecompressPayload(f, CompLZO, 0); err != nil || string(out) != "hello" {
			t.Errorf("%s: %q, %v", name, out, err)
		}
	}
}

// Every cut of a file, and every flipped byte of a small one, is refused or
// read back correctly; none panics.
func TestLZO_TruncationsAndDamage(t *testing.T) {
	raw := payloadFor(2000)
	a, _ := CompressPayload(raw, CompLZO)
	for n := 0; n < len(a); n++ {
		noPanic(t, "a cut file", func() {
			if _, err := DecompressPayload(a[:n], CompLZO, 0); !errors.Is(err, ErrSyntax) {
				t.Errorf("cut at %d of %d: %v", n, len(a), err)
			}
		})
	}
	for i := range a {
		b := append([]byte{}, a...)
		b[i] ^= 0x55
		noPanic(t, "a damaged file", func() {
			// a flipped byte is refused: every byte is covered by a magic, a
			// length, a method or flag check, or a checksum
			if out, err := DecompressPayload(b, CompLZO, 0); err == nil && !bytes.Equal(out, raw) {
				t.Errorf("byte %d flipped: read as %d other bytes", i, len(out))
			}
		})
	}
}

// A block that declares more than the room left is refused before its scratch
// is allocated.
func TestLZO_DeclaredSizeRefusedBeforeDecoding(t *testing.T) {
	// dlen 1 MiB from 5000 compressed bytes (within the format's expansion)
	body := make([]byte, 5000)
	blk := binary.BigEndian.AppendUint32(nil, 1<<20)
	blk = binary.BigEndian.AppendUint32(blk, uint32(len(body)))
	blk = append(append(blk, 0, 0, 0, 0), body...)
	f := lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D), blk, lzoEnd)
	if _, err := DecompressPayload(f, CompLZO, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("declared size past the bound: %v", err)
	}
	refused := testing.AllocsPerRun(20, func() { _, _ = DecompressPayload(f, CompLZO, 1000) })
	decoded := testing.AllocsPerRun(20, func() { _, _ = DecompressPayload(f, CompLZO, 2<<20) })
	if refused >= decoded {
		t.Errorf("a refused file costs %v allocations, a decoded one %v: the scratch was made", refused, decoded)
	}
	// a block declaring 4 GiB - 1 is refused under any bound, and builds nothing
	big := binary.BigEndian.AppendUint32(nil, 0xffffffff)
	big = binary.BigEndian.AppendUint32(big, 5)
	big = append(big, 0, 0, 0, 0, 1, 2, 3, 4, 5)
	if _, err := DecompressPayload(lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D), big, lzoEnd), CompLZO, 0); !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrSyntax) {
		t.Errorf("4 GiB block: %v", err)
	}
}

// The scratch size is the block plus the pad, and a block whose sum does not fit
// an int has none: on a 32-bit int that is 2^31-16 bytes or more, where the sum
// wrapped negative and the slice panicked.
func TestLZO_ScratchSizeFitsTheInt(t *testing.T) {
	const maxInt = uint64(math.MaxInt)
	for _, c := range []struct {
		dlen uint64
		want int
		ok   bool
	}{
		{0, lzoScratchPad, true},
		{1 << 18, 1<<18 + lzoScratchPad, true},
		{maxInt - lzoScratchPad, math.MaxInt, true},
		{maxInt - lzoScratchPad + 1, 0, false},
		{maxInt, 0, false},
		{maxInt + 1, 0, false},
	} {
		got, ok := lzoScratchSize(c.dlen)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("lzoScratchSize(%d) = %d, %v; want %d, %v", c.dlen, got, ok, c.want, c.ok)
		}
	}
}

// End to end on a 32-bit int: a block of 2^31-8 bytes, from a compressed body
// large enough to pass the expansion bound, under a limit that allows it, is
// refused as too large instead of panicking on a negative slice bound. It only
// runs where int is 32 bits (GOARCH=386, arm): elsewhere the same file would ask
// for a 2 GiB scratch, which the test must not allocate.
func TestLZO_BlockPastA32BitIntIsRefused(t *testing.T) {
	if strconv.IntSize != 32 {
		t.Skip("needs a 32-bit int; TestLZO_ScratchSizeFitsTheInt covers the arithmetic")
	}
	const dlen = 0x7ffffff8
	body := make([]byte, dlen/lzo.MaxExpansion+1)
	blk := binary.BigEndian.AppendUint32(nil, dlen)
	blk = binary.BigEndian.AppendUint32(blk, uint32(len(body)))
	blk = append(append(blk, 0, 0, 0, 0), body...)
	f := lzoFile(lzoHdr(0x1040, 1, lzoFAdler32D), blk, lzoEnd)
	if _, err := DecompressPayload(f, CompLZO, 0x7fffffff); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("block of %d bytes on a 32-bit int: %v", dlen, err)
	}
}

// A real bomb: 32 MiB of zeros in a few hundred kilobytes, bounded by the output
// limit. The negative control raises the limit and shows the test sees the bound.
func TestLZO_Bomb(t *testing.T) {
	old := debug.SetMemoryLimit(512 << 20)
	defer debug.SetMemoryLimit(old)
	packed, err := CompressPayload(make([]byte, 32<<20), CompLZO)
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) > 1<<18 {
		t.Fatalf("the bomb is %d bytes", len(packed))
	}
	alloc := func(limit uint64, wantErr bool) uint64 {
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		_, err := DecompressPayload(packed, CompLZO, limit)
		runtime.ReadMemStats(&b)
		if wantErr != errors.Is(err, ErrTooLarge) || (!wantErr && err != nil) {
			t.Errorf("limit %d: %v", limit, err)
		}
		return b.TotalAlloc - a.TotalAlloc
	}
	if bounded := alloc(1<<20, true); bounded > 8<<20 {
		t.Errorf("the bounded reader allocated %d bytes", bounded)
	}
	if unbounded := alloc(64<<20, false); unbounded < 32<<20 {
		t.Errorf("with the bound raised only %d bytes were allocated: the test cannot see the bound", unbounded)
	}
}

// sinkFailAt accepts n bytes and then fails.
type sinkFailAt struct{ n int }

func (f *sinkFailAt) Write(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("sink failed")
	}
	if len(p) > f.n {
		k := f.n
		f.n = 0
		return k, errors.New("sink failed")
	}
	f.n -= len(p)
	return len(p), nil
}

// A failing sink is an error at the write of a large payload and at the close
// of a small one, each named for the format.
func TestLZO_SinkFailures(t *testing.T) {
	for name, c := range map[string]struct {
		size, failAt int
	}{
		"write": {300000, 0},
		"close": {10, 40},
	} {
		err := lzoCompressTo(&sinkFailAt{c.failAt}, payloadFor(c.size))
		if err == nil || !strings.HasPrefix(err.Error(), "uimage: lzo: ") || !strings.Contains(err.Error(), "sink failed") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := lzoCompressTo(&sinkFailAt{1 << 30}, payloadFor(10)); err != nil {
		t.Errorf("a sink that holds: %v", err)
	}
}

// Every cut inside the header is named as a truncated header, not as another
// fault, and a name is walked through.
func TestLZO_HeaderCutsAreNamed(t *testing.T) {
	good := lzoHdr(0x1040, 1, 0x03000001)
	for n := len(lzoMagic); n < len(good); n++ {
		noPanic(t, "a cut header", func() {
			_, err := DecompressPayload(good[:n], CompLZO, 0)
			if !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), "truncated header") {
				t.Errorf("cut at %d of %d: %v", n, len(good), err)
			}
		})
	}
	for n := 0; n < len(lzoMagic); n++ {
		if _, err := DecompressPayload(good[:n], CompLZO, 0); !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), "bad magic") {
			t.Errorf("magic cut at %d: %v", n, err)
		}
	}
	// a header with a three-byte name, cut inside the name and inside the sum
	var h []byte
	h = binary.BigEndian.AppendUint16(h, 0x1040)
	h = binary.BigEndian.AppendUint16(h, 0x20a0)
	h = binary.BigEndian.AppendUint16(h, 0x0940)
	h = append(h, 1, 5)
	h = binary.BigEndian.AppendUint32(h, lzoFAdler32D)
	h = append(h, make([]byte, 12)...)
	h = append(h, 3, 'a', 'b', 'c')
	h = binary.BigEndian.AppendUint32(h, adler32.Checksum(h))
	named := append(append([]byte{}, lzoMagic...), h...)
	if out, err := DecompressPayload(lzoFile(named, lzoStored([]byte("hello")), lzoEnd), CompLZO, 0); err != nil || string(out) != "hello" {
		t.Errorf("named file: %q, %v", out, err)
	}
	for n := len(lzoMagic) + 20; n < len(named); n++ {
		if _, err := DecompressPayload(named[:n], CompLZO, 0); !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), "truncated header") {
			t.Errorf("named cut at %d of %d: %v", n, len(named), err)
		}
	}
}

// A block whose body does not decode, or decodes to other than the declared
// size, is refused with the block's offset and cause.
func TestLZO_BlockDecodeFaults(t *testing.T) {
	good := lzoHdr(0x1040, 1, 0x03000001)
	block := func(dlen uint32, body []byte, sum uint32) []byte {
		b := binary.BigEndian.AppendUint32(nil, dlen)
		b = binary.BigEndian.AppendUint32(b, uint32(len(body)))
		b = binary.BigEndian.AppendUint32(b, sum)
		return append(b, body...)
	}
	// a literal run of "hello" and the end-of-stream marker
	hello := []byte{22, 'h', 'e', 'l', 'l', 'o', 0x11, 0, 0}
	for _, c := range []struct {
		name string
		in   []byte
		want string
	}{
		{"corrupt body", lzoFile(good, block(20, bytes.Repeat([]byte{0xff}, 8), 0), lzoEnd), "block at 0:"},
		{"short decode", lzoFile(good, block(10, hello, adler32.Checksum([]byte("hello"))), lzoEnd), "block decodes to 5 bytes, declared 10"},
	} {
		noPanic(t, c.name, func() {
			_, err := DecompressPayload(c.in, CompLZO, 0)
			if !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want ErrSyntax naming %q", c.name, err, c.want)
			}
		})
	}
}

// sinkFailFirst fails its first write and accepts every later one, so only the
// step that wrote first can report the failure.
type sinkFailFirst struct{ failed bool }

func (f *sinkFailFirst) Write(p []byte) (int, error) {
	if !f.failed {
		f.failed = true
		return 0, errors.New("sink failed once")
	}
	return len(p), nil
}

// The failure of the write is reported by the write, not left to the close.
func TestEncoders_WriteFailureIsReportedByTheWrite(t *testing.T) {
	if err := lzoCompressTo(&sinkFailFirst{}, payloadFor(300000)); err == nil || !strings.Contains(err.Error(), "sink failed once") {
		t.Errorf("lzo: %v", err)
	}
	if err := lzmaCompressTo(&sinkFailFirst{}, payloadFor(1<<20), 1<<20); err == nil || !strings.Contains(err.Error(), "sink failed once") {
		t.Errorf("lzma: %v", err)
	}
}
