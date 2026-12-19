package fwimg

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"math"

	cbzip2 "github.com/go-compressions/bzip2"
	"github.com/go-compressions/lz4"
)

// L5: the payload compressions a uImage can carry. U-Boot names the
// compression by container, not by algorithm (docs/spec-notes.md 5.2): code 1 is
// a gzip file, code 5 an LZ4 frame (LZ4F_MAGIC 0x184D2204, include/image.h:
// IH_COMP_LZ4 = 5), not a raw block. mkimage never compresses, so the payload is
// compressed here and the header only records which container it is.
const (
	// CompBzip2 is IH_COMP_BZIP2: the payload is one bzip2 stream ("BZh" magic
	// 42 5a 68), written at level 9 like bzip2(1)'s default.
	CompBzip2 = 2
	// CompLZMA is IH_COMP_LZMA (include/image.h:254): the payload is one
	// LZMA_Alone stream (13-byte header, magic 5d 00 as the writer emits it),
	// what `xz --format=lzma` writes.
	CompLZMA = 3
	// CompLZO is IH_COMP_LZO (include/image.h:255): the payload is one lzop file
	// (magic 89 4c 5a 4f), with one adler32 per block of plain data, the only
	// checksum layout U-Boot's parser skips correctly.
	CompLZO = 4
	// CompLZ4 is IH_COMP_LZ4: the payload is one standard LZ4 frame.
	CompLZ4 = 5
	// CompZstd is IH_COMP_ZSTD (include/image.h:257): the payload is one
	// Zstandard frame (magic 28 b5 2f fd), written at klauspost/compress's
	// SpeedBestCompression with one encoder goroutine so the bytes are
	// reproducible.
	CompZstd = 6
)

// CompFromName maps a --uimage-comp name (none, gzip, bzip2, lz4, zstd) to the header code.
func CompFromName(s string) (byte, error) {
	switch s {
	case "", "none":
		return CompNone, nil
	case "gzip":
		return CompGzip, nil
	case "bzip2":
		return CompBzip2, nil
	case "lzma":
		return CompLZMA, nil
	case "lzo":
		return CompLZO, nil
	case "lz4":
		return CompLZ4, nil
	case "zstd":
		return CompZstd, nil
	}
	return 0, fmt.Errorf("%w: unknown uimage compression %q (want none, gzip, bzip2, lzma, lzo, lz4, zstd)", ErrFormat, s)
}

// CompressPayload compresses payload into the container comp names. CompNone
// returns it as it is. The output is reproducible: a gzip file has no
// modification time, no name and the fixed header of the best-compression
// level, an LZ4 frame is lz4.CompressFrame's deterministic one. A comp this
// package cannot write is refused (ErrFormat).
func CompressPayload(payload []byte, comp byte) ([]byte, error) {
	switch comp {
	case CompNone:
		return payload, nil
	case CompGzip:
		var b bytes.Buffer
		// BestCompression is a valid level and a bytes.Buffer never fails to
		// write, so none of these three can return an error: they are ignored
		// rather than guarded by a branch no input reaches.
		zw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		// A zero Header is what makes it reproducible: ModTime zero writes MTIME 0.
		_, _ = zw.Write(payload)
		_ = zw.Close()
		return b.Bytes(), nil
	case CompBzip2:
		var b bytes.Buffer
		// Level 9 is valid and a bytes.Buffer never fails to write: as for gzip,
		// no error can come out of these.
		zw, _ := cbzip2.NewWriterLevel(&b, 9)
		_, _ = zw.Write(payload)
		_ = zw.Close()
		return b.Bytes(), nil
	case CompLZMA:
		return lzmaCompress(payload)
	case CompLZO:
		return lzoCompress(payload)
	case CompLZ4:
		return lz4.CompressFrame(payload), nil
	case CompZstd:
		return zstdCompress(payload)
	}
	return nil, fmt.Errorf("%w: cannot write a %s compressed uImage payload", ErrFormat, nameOr(uimageComp, comp, "unknown"))
}

// DecompressPayload is the inverse of CompressPayload for a payload of at most
// maxOut decompressed bytes (zero means DefaultMaxSize; the bound is capped at
// the largest int). A payload that expands past it is refused with ErrTooLarge,
// before it is held in memory for gzip and bzip2 (the reader stops one byte
// past the bound) and before the buffer is made for LZ4 (lz4.DecompressFrameLimit). A
// stream that is not the container, or is cut or damaged, is ErrSyntax. A zstd
// frame whose window exceeds max(maxOut, 1 MiB) is refused with ErrTooLarge
// (its own message), even if its content would fit. A comp
// this package cannot read is ErrFormat.
func DecompressPayload(payload []byte, comp byte, maxOut uint64) ([]byte, error) {
	limit := maxFill(maxOut)
	if limit > math.MaxInt32 {
		limit = math.MaxInt32
	}
	switch comp {
	case CompNone:
		if uint64(len(payload)) > limit {
			return nil, fmt.Errorf("%w: %d bytes, limit %d", ErrTooLarge, len(payload), limit)
		}
		return payload, nil
	case CompGzip:
		zr, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("uimage: %w: gzip: %v", ErrSyntax, err)
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, int64(limit)+1))
		if err != nil {
			return nil, fmt.Errorf("uimage: %w: gzip: %v", ErrSyntax, err)
		}
		if uint64(len(out)) > limit {
			return nil, fmt.Errorf("%w: the gzip payload expands past %d bytes", ErrTooLarge, limit)
		}
		return out, nil
	case CompBzip2:
		// compress/bzip2 has no output limit of its own: the reader stops one
		// byte past the bound, as for gzip.
		out, err := io.ReadAll(io.LimitReader(bzip2.NewReader(bytes.NewReader(payload)), int64(limit)+1))
		if err != nil {
			return nil, fmt.Errorf("uimage: %w: bzip2: %v", ErrSyntax, err)
		}
		if uint64(len(out)) > limit {
			return nil, fmt.Errorf("%w: the bzip2 payload expands past %d bytes", ErrTooLarge, limit)
		}
		return out, nil
	case CompLZMA:
		return lzmaDecompress(payload, limit)
	case CompLZO:
		return lzoDecompress(payload, limit)
	case CompLZ4:
		out, err := lz4.DecompressFrameLimit(payload, int(limit))
		switch {
		case errors.Is(err, lz4.ErrTooLarge):
			return nil, fmt.Errorf("%w: the LZ4 payload expands past %d bytes", ErrTooLarge, limit)
		case err != nil:
			return nil, fmt.Errorf("uimage: %w: lz4: %v", ErrSyntax, err)
		}
		return out, nil
	case CompZstd:
		return zstdDecompress(payload, limit)
	}
	return nil, fmt.Errorf("uimage: %w: the payload is %s compressed", ErrFormat, nameOr(uimageComp, comp, "unknown"))
}
