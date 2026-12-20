package fwimg

import (
	"errors"
	"fmt"

	"github.com/klauspost/compress/zstd"
)

// zstdMinMemory is the floor of the decoder's memory and window bound.
const zstdMinMemory = 1 << 20

// Seams for tests: options appended after ours, so a test can make the
// library refuse construction and reach the error return. Empty in production.
var (
	zstdTestEncOpts []zstd.EOption
	zstdTestDecOpts []zstd.DOption
)

// zstdCompress writes payload as ONE Zstandard frame. The encoder runs on one
// goroutine at an explicit level, so the bytes are reproducible. EncodeAll
// records the content size in the frame header; U-Boot does not need it
// (lib/zstd/zstd.c:36-55 finds the frame size by walking the blocks and
// decodes into a buffer of ih_size's unc_len), but DecompressPayload uses it to
// refuse a bomb before decoding.
func zstdCompress(payload []byte) ([]byte, error) {
	enc, err := zstd.NewWriter(nil, append([]zstd.EOption{
		zstd.WithEncoderConcurrency(1),
		zstd.WithEncoderLevel(zstd.SpeedBestCompression),
		zstd.WithEncoderCRC(true),
	}, zstdTestEncOpts...)...)
	if err != nil {
		return nil, fmt.Errorf("uimage: zstd: %w", err)
	}
	defer enc.Close()
	return enc.EncodeAll(payload, nil), nil
}

// zstdFirstFrame returns the bytes of the first frame of p and refuses
// anything after it. U-Boot decodes only the first frame and ignores what
// follows (lib/zstd/zstd.c:36-55, zstd_find_frame_compressed_size then
// zstd_decompress_dctx on that length): an image whose payload carries more
// would boot while showing a different content, so it is refused here rather
// than silently trimmed. A skippable frame first is refused too: it decodes to
// nothing.
func zstdFirstFrame(p []byte) ([]byte, zstd.Header, error) {
	var h zstd.Header
	rest, err := h.DecodeAndStrip(p)
	if err != nil {
		return nil, h, err
	}
	if h.Skippable {
		return nil, h, errors.New("the first frame is a skippable frame")
	}
	if h.DictionaryID != 0 {
		return nil, h, fmt.Errorf("the frame needs dictionary %d", h.DictionaryID)
	}
	off := len(p) - len(rest)
	for {
		if len(p)-off < 3 {
			return nil, h, errors.New("truncated block header")
		}
		bh := uint32(p[off]) | uint32(p[off+1])<<8 | uint32(p[off+2])<<16
		off += 3
		size := int(bh >> 3)
		switch (bh >> 1) & 3 {
		case 1: // RLE: one byte stands for size repeats
			size = 1
		case 3:
			return nil, h, errors.New("reserved block type")
		}
		if len(p)-off < size {
			return nil, h, errors.New("truncated block")
		}
		off += size
		if bh&1 != 0 {
			break
		}
	}
	// Content_Checksum_flag is bit 2 of the Frame_Header_Descriptor (byte 4).
	if p[4]&4 != 0 {
		if len(p)-off < 4 {
			return nil, h, errors.New("truncated content checksum")
		}
		off += 4
	}
	if off != len(p) {
		return nil, h, fmt.Errorf("%d bytes follow the first frame (U-Boot would ignore them)", len(p)-off)
	}
	return p[:off], h, nil
}

// zstdDecompress decodes one frame into at most limit bytes. The bound is the
// decoder's own (WithDecoderMaxMemory, which also caps the window it will
// allocate for) and, when the header states the content size, it is checked
// before anything is decoded. One decoder goroutine, low-memory mode.
func zstdDecompress(payload []byte, limit uint64) ([]byte, error) {
	frame, h, err := zstdFirstFrame(payload)
	if err != nil {
		return nil, fmt.Errorf("uimage: %w: zstd: %v", ErrSyntax, err)
	}
	if h.HasFCS && h.FrameContentSize > limit {
		return nil, fmt.Errorf("%w: the zstd payload expands past %d bytes", ErrTooLarge, limit)
	}
	// The decoder refuses a frame whose window exceeds its memory bound, even
	// when the content is a few bytes, so the bound has a floor of 1 MiB (the
	// window of this package's own encoder; a piped `zstd -3` writes 2 MiB, which
	// the README documents as refused under a small --max-size). The output
	// is checked against the exact limit below. What is bounded is the decoded
	// size (max(limit, 1 MiB)) and the window; the output grows by append, so old
	// and new buffers coexist and the peak is a small multiple of the limit
	// (measured: 790 MB for a 32 KB bomb at the 256 MiB default).
	mem := max(limit, zstdMinMemory)
	dec, err := zstd.NewReader(nil, append([]zstd.DOption{
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(mem),
		zstd.WithDecoderMaxWindow(mem),
	}, zstdTestDecOpts...)...)
	if err != nil {
		return nil, fmt.Errorf("uimage: zstd: %w", err)
	}
	defer dec.Close()
	out, err := dec.DecodeAll(frame, nil)
	switch {
	case errors.Is(err, zstd.ErrWindowSizeExceeded):
		return nil, fmt.Errorf("%w: the zstd frame asks for a window larger than %d bytes, which this reader refuses (the window is bounded by --max-size with a 1 MiB floor, and the frame may be refused at any limit)", ErrTooLarge, mem)
	case errors.Is(err, zstd.ErrDecoderSizeExceeded):
		return nil, fmt.Errorf("%w: the zstd payload expands past %d bytes", ErrTooLarge, limit)
	case err != nil:
		return nil, fmt.Errorf("uimage: %w: zstd: %v", ErrSyntax, err)
	}
	if uint64(len(out)) > limit {
		return nil, fmt.Errorf("%w: the zstd payload expands past %d bytes", ErrTooLarge, limit)
	}
	return out, nil
}
