package fwimg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"

	"github.com/go-compressions/xz/lzma"
)

// lzmaHeaderLen is the LZMA_Alone header: properties (1), dictionary size (4),
// uncompressed size (8). U-Boot's lzmaBuffToBuffDecompress reads exactly this
// (lib/lzma/LzmaTools.c:12-18, :64-71).
const lzmaHeaderLen = 13

// Dictionary sizes the writer picks: U-Boot ignores the header's dictionary
// (LzmaDecode uses the output buffer as the window, LzmaDec.c:1331-1354), so the
// writer only needs a window the payload fits in, and a smaller one bounds the
// encoder's memory (about 8 to 12 times the dictionary).
const (
	lzmaMinDict = 1 << 12
	lzmaMaxDict = 1 << 23 // the dictionary of preset 6
)

// lzmaDict is the smallest power of two that holds n bytes, within
// [lzmaMinDict, lzmaMaxDict]. A power of two keeps the low byte of the header's
// dictionary field zero, so the payload starts 5d 00, the two bytes U-Boot
// recognises (boot/image.c:213-214).
func lzmaDict(n int) uint32 {
	if n <= lzmaMinDict {
		return lzmaMinDict
	}
	if n >= lzmaMaxDict {
		return lzmaMaxDict
	}
	return 1 << bits.Len(uint(n-1))
}

// lzmaCompress writes payload as an LZMA_Alone stream, what `xz --format=lzma`
// writes: preset 6 (lc=3 lp=0 pb=2, so the properties byte is 0x5d), the size
// field all ones (unknown) and an end marker. U-Boot accepts that pairing
// (LzmaDec.c:925-1028: at the output limit it looks for the marker).
func lzmaCompress(payload []byte) ([]byte, error) {
	var b bytes.Buffer
	// The sink is memory and the dictionary size is always valid, so the error
	// is nil here; lzmaCompressTo is where the failures are exercised.
	err := lzmaCompressTo(&b, payload, lzmaDict(len(payload)))
	return b.Bytes(), err
}

// lzmaCompressTo writes the stream to dst with the given dictionary size; a
// size the encoder refuses, or a sink that fails, is an error.
func lzmaCompressTo(dst io.Writer, payload []byte, dict uint32) error {
	cfg := lzma.DefaultWriterConfig()
	cfg.DictSize = dict
	// One error path for the configuration, the write and the close: the first
	// failure is the one reported, and a later step never runs after it.
	w, err := lzma.NewWriterConfig(dst, cfg)
	if err == nil {
		_, err = w.Write(payload)
	}
	if err == nil {
		err = w.Close()
	}
	if err != nil {
		return fmt.Errorf("uimage: lzma: %w", err)
	}
	return nil
}

// oneByteSource hands the decoder one byte per Read, so it reads nothing ahead
// and what is left of the input after the stream is exact.
type oneByteSource struct{ r *bytes.Reader }

func (s oneByteSource) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return s.r.Read(p[:1])
}

// lzmaDecompress decodes one LZMA_Alone stream into at most limit bytes.
//
// What U-Boot does that this reader refuses, because the device would boot
// something other than what the file says: bytes after the stream (LzmaTools.c
// passes the whole input and never checks what is left).
//
// A header whose properties byte is 225 or more is refused by U-Boot too
// (SZ_ERROR_UNSUPPORTED), so reader and device agree there.
//
// The bounds: a header that states a size above limit is refused before
// anything is decoded; the decoder's window is allocated lazily and capped at
// max(limit, 4 KiB), as the output never needs more; and the output is read
// through a reader that stops one byte past limit, so a stream without a size
// (an end marker) is bounded too.
func lzmaDecompress(payload []byte, limit uint64) ([]byte, error) {
	if len(payload) < lzmaHeaderLen {
		return nil, fmt.Errorf("uimage: %w: lzma: truncated header (%d bytes)", ErrSyntax, len(payload))
	}
	if payload[0] >= 9*5*5 {
		return nil, fmt.Errorf("uimage: %w: lzma: properties byte %#x is out of range", ErrSyntax, payload[0])
	}
	if size := binary.LittleEndian.Uint64(payload[5:13]); size != ^uint64(0) && size > limit {
		return nil, fmt.Errorf("%w: the lzma payload declares %d bytes, past %d", ErrTooLarge, size, limit)
	}
	src := bytes.NewReader(payload)
	r, err := lzma.ReaderConfig{MaxDictionary: int(max(limit, lzmaMinDict))}.NewReader(oneByteSource{src})
	// The header was checked above, so the reader's own header read cannot fail;
	// its error and the stream's share one path.
	var out []byte
	if err == nil {
		out, err = io.ReadAll(io.LimitReader(r, int64(limit)+1))
	}
	if err != nil {
		if errors.Is(err, lzma.ErrTooLarge) {
			return nil, fmt.Errorf("%w: the lzma payload expands past %d bytes", ErrTooLarge, limit)
		}
		return nil, fmt.Errorf("uimage: %w: lzma: %v", ErrSyntax, err)
	}
	if uint64(len(out)) > limit {
		return nil, fmt.Errorf("%w: the lzma payload expands past %d bytes", ErrTooLarge, limit)
	}
	if src.Len() != 0 {
		return nil, fmt.Errorf("uimage: %w: lzma: %d bytes follow the stream (U-Boot would ignore them)", ErrSyntax, src.Len())
	}
	return out, nil
}
