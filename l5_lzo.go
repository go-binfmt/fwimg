package fwimg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"

	"github.com/go-compressions/lzo"
)

// The lzop file the payload is. U-Boot's parser (lib/lzo/lzo1x_decompress.c,
// parse_header :45-76 and lzop_decompress :78-139) reads fields at fixed
// offsets and checks only the 9-byte magic. It skips exactly one 4-byte checksum
// word per block, so a file whose flags put zero or two words there is
// misparsed by the device. This reader follows the same layout and refuses what
// would be misparsed or ignored.
var lzoMagic = []byte{0x89, 'L', 'Z', 'O', 0, 0x0d, 0x0a, 0x1a, 0x0a}

// lzop flag bits (the lzop file format).
const (
	lzoFAdler32D   = 0x00000001
	lzoFAdler32C   = 0x00000002
	lzoFExtra      = 0x00000040
	lzoFCRC32D     = 0x00000100
	lzoFCRC32C     = 0x00000200
	lzoFMultipart  = 0x00000400
	lzoFFilter     = 0x00000800
	lzoFHeaderCRC  = 0x00001000
	lzoScratchPad  = 16 // DecodeBlock may write this far past the block
	lzoMinVersion  = 0x0940
	lzoMethodFirst = 1
	lzoMethodLast  = 3
)

// lzoCompress writes payload as an lzop file: the writer's default header
// (version 0x1040, method 1, an adler32 of each block's plain data, no
// compressed-data checksum) and 256 KiB blocks. That header is exactly the shape
// U-Boot's skip arithmetic expects.
func lzoCompress(payload []byte) ([]byte, error) {
	var b bytes.Buffer
	// The sink is memory, so the error is nil here; lzoCompressTo is where the
	// failures are exercised.
	err := lzoCompressTo(&b, payload)
	return b.Bytes(), err
}

// lzoCompressTo writes the file to dst; a failing sink is an error.
func lzoCompressTo(dst io.Writer, payload []byte) error {
	w := lzo.NewWriter(dst)
	// One error path: the first failure is reported, and Close never runs after
	// a failed Write.
	_, err := w.Write(payload)
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return fmt.Errorf("uimage: lzo: %w", err)
	}
	return nil
}

// lzoReader walks the bytes of an lzop file.
//
// The reader is sticky: once a take runs past the end it returns nil and every
// later take returns nil too, so a caller checks r.short once per group.
type lzoReader struct {
	p     []byte
	off   int
	short bool
}

// take returns the next n bytes, or nil (and marks the reader short) when fewer
// remain. A nil result for n == 0 is never produced: it returns an empty slice.
func (r *lzoReader) take(n int) []byte {
	if r.short || n < 0 || len(r.p)-r.off < n {
		r.short = true
		return nil
	}
	s := r.p[r.off : r.off+n : r.off+n]
	r.off += n
	return s
}

// be32 returns the next big-endian word, 0 once the reader is short.
func (r *lzoReader) be32() uint32 {
	s := r.take(4)
	if s == nil {
		return 0
	}
	return binary.BigEndian.Uint32(s)
}

// lzoHeader parses the file header and returns the flags.
func lzoHeader(r *lzoReader) (flags uint32, err error) {
	if !bytes.Equal(r.take(len(lzoMagic)), lzoMagic) { // a short read is nil
		return 0, errors.New("bad magic")
	}
	start := r.off
	v := r.take(7) // version, library version, version needed, method
	if v == nil {
		return 0, errors.New("truncated header")
	}
	version := binary.BigEndian.Uint16(v)
	if method := v[6]; method < lzoMethodFirst || method > lzoMethodLast {
		return 0, fmt.Errorf("method %d is not LZO1X", method)
	}
	if version >= lzoMinVersion {
		r.take(1) // level
	}
	flags = r.be32()
	if r.short {
		return 0, errors.New("truncated header")
	}
	switch {
	case flags&lzoFMultipart != 0:
		return 0, errors.New("multipart files are not supported")
	case flags&lzoFExtra != 0:
		return 0, errors.New("the extra-field flag is not handled by U-Boot")
	case flags&lzoFFilter != 0:
		return 0, errors.New("the filter flag is not supported")
	case flags&(lzoFAdler32C|lzoFCRC32C) != 0:
		return 0, errors.New("a compressed-data checksum flag is set: U-Boot skips one checksum word per block and would misparse")
	}
	d := flags & (lzoFAdler32D | lzoFCRC32D)
	if d != lzoFAdler32D && d != lzoFCRC32D {
		return 0, errors.New("the uncompressed-data checksum flags must name exactly one checksum: U-Boot skips one checksum word per block and would misparse")
	}
	r.take(8) // mode, mtime low
	if version >= lzoMinVersion {
		r.take(4) // mtime high
	}
	if n := r.take(1); n != nil {
		r.take(int(n[0])) // name
	}
	sum := r.be32()
	if r.short {
		return 0, errors.New("truncated header")
	}
	// U-Boot never checks it; a damaged header is still a damaged file.
	hdr := r.p[start : r.off-4]
	var want uint32
	if flags&lzoFHeaderCRC != 0 {
		want = crc32.ChecksumIEEE(hdr)
	} else {
		want = adler32.Checksum(hdr)
	}
	if sum != want {
		return 0, errors.New("header checksum mismatch")
	}
	return flags, nil
}

// lzoScratchSize is the size of the buffer a block of dlen decoded bytes needs:
// dlen plus the pad DecodeBlock may write past it. It reports false when that
// sum does not fit an int, which on a 32-bit platform is a block of 2^31-16
// bytes or more: the sum would wrap negative and the slice below would panic.
func lzoScratchSize(dlen uint64) (int, bool) {
	if dlen > uint64(math.MaxInt-lzoScratchPad) {
		return 0, false
	}
	return int(dlen) + lzoScratchPad, true
}

// lzoDecompress decodes an lzop file into at most limit bytes. A block that
// declares more than the room left is refused (ErrTooLarge) before its scratch
// is allocated, and so is one that declares more than the format can expand to
// from its compressed size.
func lzoDecompress(payload []byte, limit uint64) ([]byte, error) {
	bad := func(format string, a ...any) ([]byte, error) {
		return nil, fmt.Errorf("uimage: %w: lzo: %s", ErrSyntax, fmt.Sprintf(format, a...))
	}
	r := &lzoReader{p: payload}
	flags, err := lzoHeader(r)
	if err != nil {
		return bad("%v", err)
	}
	var out, scratch []byte
	for {
		dlen32 := r.be32()
		if r.short {
			return bad("no end-of-file marker (U-Boot would fail with an input overrun)")
		}
		if dlen32 == 0 {
			break
		}
		dlen := uint64(dlen32)
		if dlen > limit-uint64(len(out)) {
			return nil, fmt.Errorf("%w: the lzo payload expands past %d bytes", ErrTooLarge, limit)
		}
		slen32 := r.be32()
		sumWord := r.take(4)
		if r.short {
			return bad("truncated block header")
		}
		slen := uint64(slen32)
		if slen == 0 || slen > dlen {
			return bad("block of %d bytes declares %d compressed", dlen, slen)
		}
		// Expansion bound: a block cannot decode to more than MaxExpansion times
		// its input, so a header that claims more is refused before the scratch.
		if dlen > slen*lzo.MaxExpansion {
			return bad("block of %d bytes cannot come from %d compressed bytes", dlen, slen)
		}
		body := r.take(int(slen))
		if r.short {
			return bad("truncated block")
		}
		start := len(out)
		if slen == dlen { // a stored block
			out = append(out, body...)
		} else {
			need, ok := lzoScratchSize(dlen)
			if !ok {
				return nil, fmt.Errorf("%w: the lzo block of %d bytes does not fit this platform's int", ErrTooLarge, dlen)
			}
			if cap(scratch) < need {
				scratch = make([]byte, need)
			}
			n, err := lzo.DecodeBlock(scratch[:need], body)
			if err != nil {
				return bad("block at %d: %v", start, err)
			}
			if uint64(n) != dlen {
				return bad("block decodes to %d bytes, declared %d", n, dlen)
			}
			out = append(out, scratch[:n]...)
		}
		var got uint32
		if flags&lzoFAdler32D != 0 {
			got = adler32.Checksum(out[start:])
		} else {
			got = crc32.ChecksumIEEE(out[start:])
		}
		if want := binary.BigEndian.Uint32(sumWord); got != want {
			return bad("block at %d: checksum mismatch", start)
		}
	}
	if r.off != len(payload) {
		return bad("%d bytes follow the end-of-file marker (U-Boot would ignore them)", len(payload)-r.off)
	}
	return out, nil
}
