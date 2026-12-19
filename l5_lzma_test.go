package fwimg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

// lzmaWithSize returns a copy of an LZMA_Alone stream with its size field set.
func lzmaWithSize(p []byte, size uint64) []byte {
	q := append([]byte{}, p...)
	binary.LittleEndian.PutUint64(q[5:13], size)
	return q
}

// The writer's header: 5d 00 .. (lc3 lp0 pb2, the bytes U-Boot matches), a
// power-of-two dictionary that holds the input, an unknown size.
func TestLZMA_WriterHeader(t *testing.T) {
	for _, c := range []struct {
		n    int
		dict uint32
	}{{0, 1 << 12}, {1, 1 << 12}, {4096, 1 << 12}, {4097, 1 << 13}, {70000, 1 << 17}, {1 << 23, 1 << 23}, {(1 << 23) + 1, 1 << 23}} {
		if got := lzmaDict(c.n); got != c.dict {
			t.Errorf("lzmaDict(%d) = %d, want %d", c.n, got, c.dict)
		}
	}
	p, err := CompressPayload(payloadFor(5000), CompLZMA)
	if err != nil {
		t.Fatal(err)
	}
	if p[0] != 0x5d || binary.LittleEndian.Uint32(p[1:5]) != 1<<13 || p[1] != 0 {
		t.Errorf("header % x", p[:13])
	}
	if binary.LittleEndian.Uint64(p[5:13]) != ^uint64(0) {
		t.Errorf("size field % x, want unknown (all ones)", p[5:13])
	}
}

// U-Boot decodes the stream and ignores what follows (LzmaTools.c passes the
// whole input and never looks at what is left): an image carrying more is
// refused, never silently trimmed.
func TestLZMA_TrailingBytesRefused(t *testing.T) {
	raw := payloadFor(3000)
	a, _ := CompressPayload(raw, CompLZMA)
	for name, p := range map[string][]byte{
		"one byte":      append(append([]byte{}, a...), 0),
		"second stream": append(append([]byte{}, a...), a...),
	} {
		if _, err := DecompressPayload(p, CompLZMA, 0); !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), "follow the stream") {
			t.Errorf("%s: %v, want ErrSyntax naming the trailing bytes", name, err)
		}
	}
}

// U-Boot accepts a stated size together with an end marker (LzmaDec.c:925-1028
// looks for the marker at the output limit). Our reader does too, and refuses a
// size the content does not match.
func TestLZMA_StatedSize(t *testing.T) {
	raw := payloadFor(3000)
	a, _ := CompressPayload(raw, CompLZMA)
	got, err := DecompressPayload(lzmaWithSize(a, uint64(len(raw))), CompLZMA, 0)
	if err != nil || !bytes.Equal(got, raw) {
		t.Errorf("size and marker: %v", err)
	}
	for _, size := range []uint64{uint64(len(raw)) - 1, 1, 0} {
		noPanic(t, "a wrong stated size", func() {
			if _, err := DecompressPayload(lzmaWithSize(a, size), CompLZMA, 0); err == nil {
				t.Errorf("stated size %d for %d bytes was accepted", size, len(raw))
			}
		})
	}
}

// Every cut of a stream is refused, none panics; a properties byte out of range
// is U-Boot's SZ_ERROR_UNSUPPORTED.
func TestLZMA_TruncationsAndDamage(t *testing.T) {
	a, _ := CompressPayload(payloadFor(2000), CompLZMA)
	for n := 0; n < len(a); n++ {
		noPanic(t, "a cut stream", func() {
			if _, err := DecompressPayload(a[:n], CompLZMA, 0); !errors.Is(err, ErrSyntax) {
				t.Errorf("cut at %d of %d: %v", n, len(a), err)
			}
		})
	}
	b := append([]byte{}, a...)
	b[0] = 225
	if _, err := DecompressPayload(b, CompLZMA, 0); !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), "properties") {
		t.Errorf("properties byte 225: %v", err)
	}
}

// The declared size is refused before any decoding, the same stream under a
// bound it fits goes through a decoder.
func TestLZMA_DeclaredSizeRefusedBeforeDecoding(t *testing.T) {
	a, _ := CompressPayload(payloadFor(3000), CompLZMA)
	f := lzmaWithSize(a, 1<<40)
	if _, err := DecompressPayload(f, CompLZMA, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("declared size past the bound: %v", err)
	}
	refused := testing.AllocsPerRun(20, func() { _, _ = DecompressPayload(f, CompLZMA, 1000) })
	decoded := testing.AllocsPerRun(20, func() { _, _ = DecompressPayload(a, CompLZMA, 1<<20) })
	if refused*2 > decoded {
		t.Errorf("a refused stream costs %v allocations, a decoded one %v: the decoder was built", refused, decoded)
	}
}

// A real bomb: a few hundred bytes that expand to 32 MiB, the size unknown
// (an end marker): only the reader's bound can stop it. The negative control
// raises the bound and shows the same test sees the 32 MiB being built.
func TestLZMA_BombWithoutSize(t *testing.T) {
	old := debug.SetMemoryLimit(512 << 20)
	defer debug.SetMemoryLimit(old)
	packed, err := CompressPayload(make([]byte, 32<<20), CompLZMA)
	if err != nil {
		t.Fatal(err)
	}
	if len(packed) > 1<<16 {
		t.Fatalf("the bomb is %d bytes", len(packed))
	}
	if binary.LittleEndian.Uint64(packed[5:13]) != ^uint64(0) {
		t.Fatal("the bomb must not state its size")
	}
	alloc := func(limit uint64, want error) uint64 {
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		_, err := DecompressPayload(packed, CompLZMA, limit)
		runtime.ReadMemStats(&b)
		if !errors.Is(err, want) && !(want == nil && err == nil) {
			t.Errorf("limit %d: %v, want %v", limit, err, want)
		}
		return b.TotalAlloc - a.TotalAlloc
	}
	if bounded := alloc(1<<20, ErrTooLarge); bounded > 16<<20 {
		t.Errorf("the bounded reader allocated %d bytes", bounded)
	}
	if unbounded := alloc(64<<20, nil); unbounded < 32<<20 {
		t.Errorf("with the bound raised only %d bytes were allocated: the test cannot see the bound", unbounded)
	}
}

// A header that states a dictionary of nearly 4 GiB over a tiny stream asks for
// no such window: U-Boot ignores the field, and the reader's window is capped by
// the bound it was given.
func TestLZMA_HugeDictionaryUnderAMemoryLimit(t *testing.T) {
	old := debug.SetMemoryLimit(256 << 20)
	defer debug.SetMemoryLimit(old)
	raw := payloadFor(500)
	a, _ := CompressPayload(raw, CompLZMA)
	b := append([]byte{}, a...)
	binary.LittleEndian.PutUint32(b[1:5], 0xffffffff)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := DecompressPayload(b, CompLZMA, 1<<20)
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 32<<20 {
		t.Errorf("a 4 GiB dictionary field allocated %d bytes", grew)
	}
	// Either outcome is bounded; what is recorded is which one it is.
	if err == nil && !bytes.Equal(got, raw) {
		t.Error("a huge dictionary field changed the content")
	}
	if err != nil && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrSyntax) {
		t.Errorf("unexpected error class: %v", err)
	}
}

// A sink that fails, or a dictionary the encoder refuses, is an error named for
// the format, at the construction, the write and the close.
func TestLZMA_EncoderFailures(t *testing.T) {
	for name, c := range map[string]struct {
		size, failAt int
		dict         uint32
	}{
		"dictionary": {10, 1 << 30, 1},
		"write":      {1 << 20, 0, 1 << 20},
		"close":      {10, 13, 1 << 20},
	} {
		err := lzmaCompressTo(&sinkFailAt{c.failAt}, payloadFor(c.size), c.dict)
		if err == nil || !strings.HasPrefix(err.Error(), "uimage: lzma: ") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := lzmaCompressTo(&sinkFailAt{1 << 30}, payloadFor(10), 1<<20); err != nil {
		t.Errorf("a sink that holds: %v", err)
	}
}

// A payload shorter than the header is a truncated stream, not a panic, and the
// one-byte source answers an empty read with nothing.
func TestLZMA_ShortInputAndEmptyRead(t *testing.T) {
	for _, n := range []int{0, 1, 5, 12} {
		noPanic(t, "a short payload", func() {
			_, err := DecompressPayload(make([]byte, n), CompLZMA, 0)
			if !errors.Is(err, ErrSyntax) || !strings.Contains(err.Error(), "truncated") {
				t.Errorf("%d bytes: %v", n, err)
			}
		})
	}
	noPanic(t, "an empty read", func() {
		if n, err := (oneByteSource{bytes.NewReader([]byte("abc"))}).Read(nil); n != 0 || err != nil {
			t.Errorf("Read(nil) = %d, %v", n, err)
		}
	})
}
