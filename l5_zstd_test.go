package fwimg

import (
	"bytes"
	"errors"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// zstdFrame builds a frame by hand: magic, a frame header descriptor and
// window descriptor, then the blocks given.
func zstdFrame(fhd byte, window byte, blocks ...[]byte) []byte {
	f := []byte{0x28, 0xb5, 0x2f, 0xfd, fhd, window}
	for _, b := range blocks {
		f = append(f, b...)
	}
	return f
}

// A raw last block of n bytes.
func zstdRawBlock(n int, last bool) []byte {
	h := uint32(n) << 3
	if last {
		h |= 1
	}
	return append([]byte{byte(h), byte(h >> 8), byte(h >> 16)}, bytes.Repeat([]byte{'a'}, n)...)
}

// U-Boot decodes the first frame and ignores the rest (lib/zstd/zstd.c:36-55):
// an image carrying more is refused here, never silently trimmed.
func TestZstd_OneFrameOnly(t *testing.T) {
	raw := payloadFor(3000)
	a, _ := CompressPayload(raw, CompZstd)
	if got, err := DecompressPayload(a, CompZstd, 0); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("one frame: %v", err)
	}
	for name, p := range map[string][]byte{
		"two frames":    append(append([]byte{}, a...), a...),
		"junk after":    append(append([]byte{}, a...), 0),
		"skippable":     append([]byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}, a...),
		"skippable end": append(append([]byte{}, a...), 0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0),
	} {
		if _, err := DecompressPayload(p, CompZstd, 0); !errors.Is(err, ErrSyntax) {
			t.Errorf("%s: %v, want ErrSyntax", name, err)
		}
	}
}

// Every cut of a frame is refused, none panics.
func TestZstd_TruncationsAndDamage(t *testing.T) {
	raw := payloadFor(2000)
	a, _ := CompressPayload(raw, CompZstd)
	for n := 0; n < len(a); n++ {
		noPanic(t, "a cut frame", func() {
			if _, err := DecompressPayload(a[:n], CompZstd, 0); !errors.Is(err, ErrSyntax) {
				t.Errorf("cut at %d of %d: %v", n, len(a), err)
			}
		})
	}
	// the content checksum covers the output: a flipped bit in the last four bytes
	b := append([]byte{}, a...)
	b[len(b)-1] ^= 1
	if _, err := DecompressPayload(b, CompZstd, 0); !errors.Is(err, ErrSyntax) {
		t.Errorf("bad checksum: %v", err)
	}
	// a reserved block type (3)
	r := zstdFrame(0x00, 0x00, []byte{0x07, 0, 0})
	if _, err := DecompressPayload(r, CompZstd, 0); !errors.Is(err, ErrSyntax) {
		t.Errorf("reserved block: %v", err)
	}
}

// The frame walk follows the three block types and the optional checksum.
func TestZstd_FrameWalk(t *testing.T) {
	// raw block (2 bytes) then RLE last block: type 1, size 5, one byte
	rle := []byte{5<<3 | 1<<1 | 1, 0, 0, 'x'}
	f := zstdFrame(0x00, 0x00, zstdRawBlock(2, false), rle)
	got, _, err := zstdFirstFrame(f)
	if err != nil || len(got) != len(f) {
		t.Fatalf("raw+rle: %d of %d, %v", len(got), len(f), err)
	}
	out, err := DecompressPayload(f, CompZstd, 0)
	if err != nil || string(out) != "aaxxxxx" {
		t.Errorf("raw+rle decodes to %q, %v", out, err)
	}
	// the flag says a checksum follows: its absence is a truncation
	if _, _, err := zstdFirstFrame(zstdFrame(0x04, 0x00, zstdRawBlock(1, true))); err == nil || !strings.Contains(err.Error(), "truncated content checksum") {
		t.Errorf("a missing checksum: %v", err)
	}
	// DecompressPayload reports the walk's cause, not a generic failure
	skippable := append([]byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}, f...)
	if _, err := DecompressPayload(skippable, CompZstd, 0); !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), "skippable") {
		t.Errorf("skippable first frame: %v", err)
	}
}

// Each refusal of the walk names its own cause: the message is what tells a
// guard from the one behind it.
func TestZstd_WalkRefusalsAreNamed(t *testing.T) {
	for _, c := range []struct {
		name string
		in   []byte
		want string
	}{
		{"bad magic", []byte("not a zstd frame at all"), "magic"},
		{"skippable first", append([]byte{0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0}, zstdFrame(0, 0, zstdRawBlock(1, true))...), "skippable"},
		{"dictionary", zstdFrame(0x01, 0x00, []byte{7}, zstdRawBlock(1, true)), "dictionary 7"},
		{"no block header", zstdFrame(0, 0), "truncated block header"},
		{"short block header", zstdFrame(0, 0, []byte{1, 0}), "truncated block header"},
		{"short block", zstdFrame(0, 0, zstdRawBlock(5, true)[:5]), "truncated block"},
		{"reserved block", zstdFrame(0, 0, []byte{3<<1 | 1, 0, 0}), "reserved block type"},
	} {
		noPanic(t, c.name, func() {
			_, _, err := zstdFirstFrame(c.in)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want it to name %q", c.name, err, c.want)
			}
		})
	}
	// "truncated block" must not be the answer for a missing header
	if _, _, err := zstdFirstFrame(zstdFrame(0, 0, []byte{1, 0})); err != nil && err.Error() == "truncated block" {
		t.Error("a short block header was reported as a short block")
	}
}

// A library that refuses to build its encoder or decoder is an error, not a
// panic, and not a silent empty result.
func TestZstd_ConstructionErrorsAreReturned(t *testing.T) {
	defer func() { zstdTestEncOpts, zstdTestDecOpts = nil, nil }()
	f, err := CompressPayload([]byte("hello"), CompZstd)
	if err != nil {
		t.Fatal(err)
	}
	zstdTestEncOpts = []zstd.EOption{zstd.WithWindowSize(1)}
	noPanic(t, "encoder", func() {
		if out, err := CompressPayload([]byte("hello"), CompZstd); err == nil || out != nil {
			t.Errorf("encoder refused to build: %v, %d bytes", err, len(out))
		}
	})
	zstdTestDecOpts = []zstd.DOption{zstd.WithDecoderMaxWindow(1)}
	noPanic(t, "decoder", func() {
		if out, err := DecompressPayload(f, CompZstd, 0); err == nil || out != nil {
			t.Errorf("decoder refused to build: %v, %d bytes", err, len(out))
		}
	})
}

// A declared content size past the bound is refused before a decoder exists:
// a decoder costs allocations a refusal does not.
func TestZstd_DeclaredSizeRefusedBeforeDecoding(t *testing.T) {
	// FCS flag 1: two bytes, value+256 = 65791 bytes declared, 3 present
	f := zstdFrame(0x40, 0x00, []byte{0xff, 0xff}, zstdRawBlock(3, true))
	if _, err := DecompressPayload(f, CompZstd, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("declared size past the bound: %v", err)
	}
	refused := testing.AllocsPerRun(20, func() { _, _ = DecompressPayload(f, CompZstd, 1000) })
	// the same frame under a bound it fits goes through a decoder
	decoded := testing.AllocsPerRun(20, func() { _, _ = DecompressPayload(f, CompZstd, 1<<20) })
	if refused*2 > decoded {
		t.Errorf("a refused frame costs %v allocations, a decoded one %v: the decoder was built", refused, decoded)
	}
}

// The bound holds for a small frame that declares a huge window or a huge
// content size, and for one that does not state its size at all.
func TestZstd_BombsAndWindowUnderAMemoryLimit(t *testing.T) {
	old := debug.SetMemoryLimit(256 << 20)
	defer debug.SetMemoryLimit(old)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	// window descriptor 0xff: the largest window the format allows (~3.75 TB)
	huge := zstdFrame(0x00, 0xff, zstdRawBlock(8, true))
	if _, err := DecompressPayload(huge, CompZstd, 1<<20); !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrSyntax) {
		t.Errorf("huge window: %v", err)
	}
	// a ~128 MiB window, content size unknown: refused under a 1 MiB bound
	win := zstdFrame(0x00, 0xc8, zstdRawBlock(8, true))
	if _, err := DecompressPayload(win, CompZstd, 1<<20); !errors.Is(err, ErrTooLarge) ||
		!strings.Contains(err.Error(), "window") || strings.Contains(err.Error(), "expands past") {
		t.Errorf("a 128 MiB window under a 1 MiB bound must be refused naming the window: %v", err)
	}
	// content size 4 GiB declared (FCS 8 bytes), one tiny block
	fcs := []byte{0x28, 0xb5, 0x2f, 0xfd, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}
	fcs = append(fcs, zstdRawBlock(4, true)...)
	if _, err := DecompressPayload(fcs, CompZstd, 1<<20); !errors.Is(err, ErrTooLarge) {
		t.Errorf("declared 4 GiB: %v", err)
	}
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 192<<20 {
		t.Errorf("refusals allocated %d bytes", grew)
	}
}

// A real bomb whose header omits the content size (a streaming writer, 1 MiB
// window): only the decoder's bound can stop it. The negative control lifts the
// bound through the test seam and shows the test would notice: the decoder then
// materialises the whole 32 MiB.
func TestZstd_BombWithoutContentSize(t *testing.T) {
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(make([]byte, 32<<20)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	packed := buf.Bytes()
	if len(packed) > 1<<18 {
		t.Fatalf("the bomb is %d bytes", len(packed))
	}
	if _, h, err := zstdFirstFrame(packed); err != nil || h.HasFCS {
		t.Fatalf("the frame must omit its content size: HasFCS=%v, %v", h.HasFCS, err)
	}
	alloc := func() uint64 {
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		_, err := DecompressPayload(packed, CompZstd, 1<<20)
		runtime.ReadMemStats(&b)
		if !errors.Is(err, ErrTooLarge) {
			t.Errorf("bomb without a content size: %v", err)
		}
		return b.TotalAlloc - a.TotalAlloc
	}
	if bounded := alloc(); bounded > 16<<20 {
		t.Errorf("the bounded decoder allocated %d bytes", bounded)
	}
	zstdTestDecOpts = []zstd.DOption{zstd.WithDecoderMaxMemory(1 << 40)}
	defer func() { zstdTestDecOpts = nil }()
	if unbounded := alloc(); unbounded < 32<<20 {
		t.Errorf("with the bound lifted only %d bytes were allocated: the test cannot see the bound", unbounded)
	}
}

// A frame written without a recorded content size (a streaming writer) is read
// under the same bound, by decoding.
func TestZstd_UnknownContentSize(t *testing.T) {
	// FHD 0x00: no FCS, not single segment, window descriptor 0x00 (1 KiB)
	f := zstdFrame(0x00, 0x00, zstdRawBlock(100, true))
	if out, err := DecompressPayload(f, CompZstd, 100); err != nil || len(out) != 100 {
		t.Errorf("at the limit: %d, %v", len(out), err)
	}
	if _, err := DecompressPayload(f, CompZstd, 99); !errors.Is(err, ErrTooLarge) {
		t.Errorf("one over: %v", err)
	}
}
