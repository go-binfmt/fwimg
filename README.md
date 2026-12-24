<p align="center"><img src="https://raw.githubusercontent.com/go-binfmt/brand/main/social/go-binfmt-fwimg.png" alt="go-binfmt/fwimg" width="720"></p>

# go-binfmt/fwimg

[![CI](https://github.com/go-binfmt/fwimg/actions/workflows/ci.yml/badge.svg)](https://github.com/go-binfmt/fwimg/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/go-binfmt/fwimg.svg)](https://pkg.go.dev/github.com/go-binfmt/fwimg)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-0A6E96)](LICENSE)

Turn an ELF executable into the image a fixed-address target loads: a **flat
binary** (`objcopy -O binary`), a **Motorola S-record** (`objcopy -O srec`), an
**Intel HEX** file (`objcopy -O ihex`), a legacy **U-Boot uImage**
(`mkimage`, optionally gzip, bzip2, lzma, lzo, lz4 or zstd compressed), a **UF2** file (`uf2conv.py`)
or a **Verilog hex** memory file (`objcopy -O verilog`). Pure Go (plus
hamadryad's cobra-compatible API for the CLI, the lz4 library,
`go-compressions/xz` and `lzo`, and `klauspost/compress/zstd`), no binutils,
no U-Boot tools, static binaries for Linux, macOS, the BSDs and Windows.

```
go install github.com/go-binfmt/fwimg/cmd/fwimg@latest   # with the pre-built --help/--usage tables, as the release binaries (-tags hamadryad_notables leaves them out)

fwimg -O binary -o kernel.img kernel.elf                 # Raspberry Pi kernel.img, QEMU -kernel
fwimg -O ihex   -o fw.hex fw.elf                         # flash programmer
fwimg -O srec   --name fw -o fw.srec fw.elf
fwimg -O uimage --load 0x80000 --entry 0x80000 --name linux -o uImage kernel.elf
```

The input can be any of those too, so any format converts to any other. The
format is recognised by its magic or syntax (ELF, Intel HEX, S-record, uImage,
UF2, Verilog hex)
and `-I` forces it; a raw file is never guessed and needs `-I binary --base`:

```
fwimg -I ihex -O binary -o fw.bin fw.hex
fwimg -I srec -O ihex -o fw.hex fw.srec
fwimg -I binary --base 0x8000000 -O srec -o fw.srec fw.bin
fwimg -O binary -o kernel.bin uImage                     # the payload of a uImage
fwimg info uImage                                        # the header, as mkimage -l prints it
```

## objcopy's options, and the two text formats in detail

Since v0.4.0 the options that shape an image are the ones objcopy has, with
the same names and the same output, byte for byte, CRLF included:

```
fwimg -O srec -j '.text*' -j .rodata -o fw.srec fw.elf   # -j: keep these sections (wildcards * ?)
fwimg -O srec -R '.*' -R '!.text' -o fw.srec fw.elf      # -R: drop these; a leading ! protects a name
fwimg -O srec --gap-fill 0xff --pad-to 0x90400 -o fw.srec fw.elf
fwimg -O ihex --change-addresses 0x100 -o fw.hex fw.elf  # --adjust-vma is the same
fwimg -O ihex --set-start 0x80010 -o fw.hex fw.elf       # or --change-start N (an increment)
fwimg -O srec --srec-addr-len auto --srec-count --crlf -o fw.srec fw.elf
fwimg -O ihex --ihex-mode objcopy --crlf -o fw.hex fw.elf
```

* `-j` / `-R` select by section name and need an ELF with section headers
  (without `-j`/`-R` the image is built from the program headers, as before).
  A name matched by a `!` pattern is never selected, whatever the order; giving
  both `-j` and `-R` is refused, because objcopy calls it undefined.
* `--gap-fill` / `--pad` (the same option, one value) fill the gaps between
  segments, and `--pad-to ADDR` pads the end; the fill is bounded by
  `--max-size` and refused before it is allocated.
* `--change-addresses` / `--adjust-vma` moves the segments and the start
  address; `--change-start` moves the start address only; the later of the two
  on the command line wins, as in objcopy. `--set-start` (or `--entry`) sets it.
* S-record: `--srec-addr-len 16|24|32|auto` writes S1/S9, S2/S8 or S3/S7 (auto
  picks the shortest that holds the highest address, as objcopy does), and
  `--srec-count` adds the S5 (or S6) count record, as srec_cat does.
* Intel HEX: `--ihex-mode linear` (default) writes type 04 and type 05 records,
  as srec_cat; `objcopy` writes type 02 below 1 MiB and type 03 for the start
  address. A start address is written in both (new in v0.4.0: an ELF's entry
  was dropped from Intel HEX before).
* `--crlf` ends every line with CR LF, as objcopy and srec_cat do (LF by default).

## FIT (v0.9.0)

```
fwimg -O fit --fit-add fdt:board.dtb --fit-add ramdisk@0x8000000:initrd.img -o kernel.fit kernel.elf
fwimg -O fit --fit-external --fit-align 1000 -o kernel.fit kernel.elf   # like mkimage -E -B 1000
fwimg info kernel.fit                                                   # as mkimage -l prints it
fwimg verify --require-hash kernel.fit                                  # every hash node
```

A FIT is a devicetree blob ([fitspec](https://fitspec.osfw.foundation/)) built
on [go-binfmt/fdt](https://github.com/go-binfmt/fdt). `-O fit` makes the input
the kernel image (load address from the image, entry from the ELF, architecture
from the ELF or `--uimage-arch`) and each `--fit-add` file another image, with
one hash node per `--fit-hash` algorithm on all of them and a configuration
`conf-1` that names them. `--fit-external` keeps the data after the structure
(`data-offset`), `--fit-position` at an absolute address (`data-position`);
`--fit-align` is mkimage `-B`, in hex and a power of two. Images are padded to 8
bytes (`mkimage -E`), or to the alignment. Signing is not supported: a FIT with
signature nodes is refused by `verify` unless `--allow-signatures`, which says
that the signatures were not checked.

`fwimg verify` reads a FIT's own hashes, so it takes no manifest; `--manifest`
with `-O fit` is refused. The reader refuses external data outside the file, in
the structure or over another image, a `load + size` that wraps, a hash node
without an algorithm or a value of the right length, a configuration naming an
image that is not there, and names that differ only by a unit address (the
CVE-2021-27138 class); `docs/spec-notes.md` section 6 lists the CVEs and each has
a regression test. Library: `WriteFIT`, `AppendFIT`, `ParseFIT`, `ParseFITReader`
(an `io.ReaderAt`: only the structure is read, external data lazily), `(*FIT).Verify`,
`(*FIT).Listing`.

## UF2, Verilog hex and compressed uImage (v0.7.0)

```
fwimg -O uimage --uimage-comp gzip --load 0x80000 --entry 0x80000 -o uImage kernel.elf
fwimg -O uimage --uimage-comp bzip2 --load 0x80000 --entry 0x80000 -o uImage kernel.elf
fwimg -O uimage --uimage-comp lz4  --load 0x80000 --entry 0x80000 -o uImage kernel.elf
fwimg -O uf2 --uf2-family rp2040 -o fw.uf2 fw.elf        # a family name or a number
fwimg -O verilog --verilog-data-width 4 -o mem.hex fw.elf
fwimg -I uf2 -O binary -o fw.bin fw.uf2
fwimg -I verilog --verilog-data-width 4 -O ihex -o fw.hex mem.hex
```

* **`--uimage-comp none|gzip|bzip2|lzma|lzo|lz4|zstd`** compresses the payload and sets `ih_comp`
  (gzip 1, bzip2 2, lzma 3, lzo 4, lz4 5, zstd 6; bzip2 is one `BZh9` stream written by
  `go-compressions/bzip2`, read back by `compress/bzip2`; zstd is one frame
  written and read by `klauspost/compress/zstd`, bytes after the frame are
  refused although U-Boot ignores them; lzma is the `.lzma` (LZMA_Alone) file
  `xz --format=lzma` writes, with `go-compressions/xz`, preset 6 and a
  dictionary of the payload size rounded up to a power of two between 4 KiB and
  8 MiB; lzo is an lzop file, one adler32 per block, written and read by
  `go-compressions/lzo`; both refuse what U-Boot ignores: trailing bytes, and
  for lzo a bad block or header checksum, a method, flag or multipart file
  its walker does not read); `ih_size` and the data CRC cover the compressed bytes, as
  mkimage does. The gzip stream is reproducible (no time, no name, a fixed
  level). Reading a compressed uImage decompresses it, bounded by `--max-size`
  (a decompression bomb is refused, not expanded). A zstd frame whose window
  exceeds `--max-size` (1 MiB at least) is refused with a message naming the
  window, even when its content would fit: for example a piped `zstd -3`
  frame of 5000 bytes (2 MiB window) under `--max-size 5000`, and a
  `--long=31` frame at any limit. `info`, `verify` and
  `--json` describe the decompressed program; the listing keeps the header as
  stored.
  **Speed of lzo.** fwimg's benchmark (`internal/bench`) has an lzo row, which
  times fwimg writing a whole uImage with `--uimage-comp lzo` (ELF in, file out)
  against `lzop -3` compressing a flat file (compression only; the mkimage wrap
  is not counted on that side), but no figure from it is published here. The published figures are those of
  the library, `go-compressions/lzo` v0.7.0
  (README, "Several cores": `offload-ccdps-4`, median of 11 interleaved rounds,
  256 KiB blocks, one core, against the distro `lzop` 1.04 run as a process): on
  Go source (33.6 MB) and on a `go` binary (17.3 MB), compression is
  0.70x and 0.68x of `lzop -1`, and decompression is 2.5x lzop on the
  Go source and 2.3x on the binary. The "1.1x to 1.6x" that the description of
  go-binfmt/fwimg#71 gave for writing lzo is withdrawn: it was a process wall
  time including process start-up, against an `lzop` unpacked into a user
  directory, on fixtures the description does not describe, and the library's own
  table does not support it for compression. This module still pins
  `go-compressions/lzo` v0.5.1 (`go.mod`), so those figures describe the library
  at v0.7.0, not this binary.
* **`-O uf2`** writes 256-byte-payload blocks (`uf2conv.py`'s layout). A block
  is cut where the next segment starts and each block is padded with zeros, so
  the last block of an image that is not a multiple of 256 carries the padding.
  `--uf2-family NAME|NUMBER` sets the family ID (the table is the one of
  microsoft/uf2 at a pinned commit; `0` is refused). The reader is strict:
  magics, block numbers, the block count and the flags are checked, and a file
  container or a not-main-flash block is refused. UF2 has no start-address
  field, so the start address (an ELF's entry or `--entry`) is not written, and an
  `--entry`, `--set-start`, `--change-start`, `--change-addresses` or `--adjust-vma` (all of which set or move the start address) prints a warning on stderr saying so (the
  exit status and the output are unchanged; an ELF's own entry does not warn).
* **`-O verilog`** is objcopy's `$readmemh` layout: `@ADDRESS` lines in
  uppercase hex and CRLF line ends. `--verilog-data-width 1..8` is the word
  width in bytes; `--verilog-endian little|big` orders the bytes within a word
  (default: the ELF's, else little). Segment addresses must be multiples of the
  width. The reader accepts `//` and `/* */` comments, `@` addresses and `_`
  digit separators, and refuses a token wider than a word.
* `FuzzUF2`, `FuzzVerilog` and `FuzzUImageComp` fuzz the three readers (corpora
  committed); the CI differential lanes compare against mkimage, `uf2conv.py`
  and objcopy and fail when a reference tool is missing. The manifest schema
  lists `uf2` and `verilog` as formats.

## Safety checks (v0.5.0)

```
fwimg -O binary --region FLASH=0x8000000:1M --region RAM=0x20000000:128K -o fw.bin fw.elf
fwimg -O binary --gap-warn 4 -o fw.bin fw.elf            # warn when the hole is over 4x the payload
fwimg -O binary --no-verify -o fw.bin fw.elf             # skip the read-back
SOURCE_DATE_EPOCH=1700000000 fwimg -O uimage --load 0x80000 -o uImage fw.elf
fwimg -O uimage --time 1700000000 --load 0x80000 -o uImage fw.elf
```

* **Gap diagnosis.** When the image would span far more than it holds, the
  refusal names the `PT_LOAD` segments and sections on each side of the largest
  gap with their LMA and VMA, and says which of `--use-vaddr` or `-R .data`
  fits. Below the refusal threshold, `--gap-warn N` (default 8) prints a warning
  when the hole is more than N times the payload. objcopy only warns on a
  negative offset.
* **`--region NAME=START:SIZE`** (repeatable, `K`/`M` suffixes) refuses a
  segment that overflows its region or lies outside every region, naming the
  segment and the byte excess, in the shape of ld's "region `X' overflowed by N
  bytes".
* **Verify after write** is on by default. The output is read back and compared
  byte for byte with what was written: a flat binary with the image's segments
  and pad, the other formats with the bytes that were encoded, in 256 KiB chunks.
  Only when they differ is the file decoded, to name the first difference by
  address (start address included). The encoders are checked against the decoders
  by the tests and the fuzzers, not on every run: decoding the file back took
  twice as long as writing it (+196 % at 32 MiB at v0.5.0). On a mismatch the
  command fails and no file is left behind. The file is written by unlink and create, as in
  v0.4.2; verification is skipped for a non-regular output (device, symlink).
  `--no-verify` turns it off; its cost is in the CI `bench` job summary.
* **`SOURCE_DATE_EPOCH`** sets the uImage time, as mkimage does
  (tools/imagetool.c). An invalid value is **refused** (mkimage writes 0).
  `--time` overrides it. With neither, the time stays **0**, deterministic;
  mkimage uses the input file's mtime instead, which is the one documented
  difference.

## Manifest, info and verify (v0.6.0)

```
fwimg -O ihex --manifest fw.json -o fw.hex fw.elf        # the image, described
fwimg info fw.hex                                        # any input: format, start, ranges, hashes
fwimg info --json fw.elf                                 # the same facts, as a manifest
fwimg verify --manifest fw.json fw.hex                   # re-read an image, check every hash
fwimg verify --manifest fw.json -I binary --base 0x8000000 fw.bin
```

* **The manifest** is JSON with a fixed key order: `format`, `base`, `entry`
  (null without one), `pad`, `size`, `data_size`, the CRC-32 and SHA-256 of the
  whole image, and per segment (and per `--region`) its address, size,
  `source` (the input file) and both hashes. An ELF input also lists its
  allocated sections. A uImage output adds its header fields. The same input
  and options give the same bytes: there is **no timestamp** unless
  `SOURCE_DATE_EPOCH` is set, then `created` is that time in UTC.
* **Addresses are strings** (`"0x8000000"`, lowercase hex) because a JSON number
  cannot hold 64 bits; sizes are integers. The hashes cover the flat image
  from `base`, the gaps filled with `pad`, which is what `-O binary` writes.
* **The schema** is `schema/manifest-1.schema.json`, JSON Schema 2020-12, with
  `additionalProperties: false` everywhere, published at
  `https://go-binfmt.github.io/fwimg/manifest-1.schema.json` and embedded in
  the library as `fwimg.ManifestSchema`. A change that is not backward
  compatible makes `manifest-2`; `schema_version` says which one a file is.
* **`info`** reads ELF, Intel HEX, S-record, uImage (compressed too), UF2,
  Verilog hex or (`-I binary --base`) a raw file. A uImage is listed exactly as `mkimage -l` does; the others print
  the manifest's facts as text, or as JSON with `--json`.
* **`verify`** recomputes from the image's bytes, in whatever format it is in,
  the base, size, start address and the hashes of the whole image and of every
  segment and region. A manifest written for the S-record checks the flat
  binary of the same image. `data_size` is not compared (a flat binary counts
  its padding). Every difference is listed; exit status 1 on any. The start
  address is compared only if the image has one.
* A manifest is read with a size bound (16 MiB, 65536 entries per list), unknown keys are refused, and
  the reader is fuzzed (`FuzzReadManifest`).

The library is `github.com/go-binfmt/fwimg`: `NewManifest`, `ReadManifest`,
`(*Manifest).JSON` and `Verify`, `ELFManifestSections`, `UImageStored`, and
`Flatten`, `SREC`, `IHEX`,
`UImage`, the L2 additions `ELFImage`, `ELFSections` (with `SectionSelect`),
`EncodeSRECOpts` and `EncodeIHEXOpts`, with `Image.GapFill`, `PadTo` and
`Offset`; the readers `DecodeIHEX`, `DecodeSREC`, `ParseUImage`, `RawImage`
and `Detect`; since v0.7.0 `EncodeUF2`, `DecodeUF2`, `VerifyUF2`,
`EncodeVerilog`, `DecodeVerilog`, `CompressPayload`, `DecompressPayload`,
`UF2Families` and `ParseUF2Family` (an `Image` of sparse segments), plus `ArchFromELF` (takes the ELF `e_machine` number) / `ArchFromName` for the uImage architecture code.

```go
flat, base, err := fwimg.Flatten(f, size, fwimg.FlattenOptions{Pad: 0xff})
srec, err := fwimg.SREC(uint32(base), flat, "fw", entry, 0)
```

This code started as `github.com/go-coff/peln/fwimg`, which is now deprecated:
the PE/COFF and UEFI side lives in go-coff, and an ELF-to-firmware converter has
nothing to do with it. `pectl objcopy` uses this module.

## The input is untrusted

An ELF header says where each segment lives and how big it is; none of that is
checked by the format. `Flatten` and the encoders refuse, with an error that wraps
a sentinel (`errors.Is`) and, for the segment checks, before the image is allocated:

| input | refusal |
|---|---|
| two segments far apart in memory (the image would be the distance between them) | `ErrTooLarge`: the image is bounded by `FlattenOptions.MaxSize` (default 256 MiB, `--max-size`) *before* `make` |
| a segment whose file range ends past the input, or whose offset + size wraps | `ErrRange`, checked against the input size you pass to `Flatten` |
| a load address + size that wraps 2^64 | `ErrAddrOverflow` |
| segments that overlap (the work would otherwise be unbounded) | `ErrOverlap` |
| `SREC`/`IHEX` data that runs past 4 GiB (it used to wrap to 0 silently) | `ErrAddrOverflow` |
| `UImage` payload of 4 GiB or more (the header field would be truncated) | `ErrFormat` |
| an S-record name or line length the one-byte count cannot hold, an Intel HEX line above 255 bytes | `ErrFormat` |
| a default `--load` / `--entry` taken from a 64-bit ELF that does not fit 32 bits | refused by the CLI: give the flag |
| an Intel HEX or S-record file with a bad checksum, no end record, records after it, overlapping records or data past 4 GiB | `ErrChecksum`, `ErrSyntax`, `ErrOverlap`, `ErrAddrOverflow`, with the line number |
| text with records scattered far apart (each piece costs the decoder) | `ErrTooLarge`: data bytes plus 16 bytes per separate piece count against `DecodeOptions.MaxSize` |
| a uImage with a bad header or data CRC, an `ih_size` past the file, or a multi-file table that does not end inside the payload | `ErrFormat` / `ErrRange` |
| a gzip, bzip2, lzma, lzo, lz4 or zstd uImage payload that expands past the limit (a bomb), or is not a valid stream | `ErrTooLarge` (the decoded size is bounded by the limit, a zstd window and an lzma dictionary by the limit with a 1 MiB and a 4 KiB floor, and a stated lzma size or lzo block size past the limit is refused before decoding; the output grows by append, so the peak memory is a small multiple of the limit, not the limit itself: measured on linux/amd64 at the 256 MiB default, with a 59 KB lzma bomb (400 MiB of zeros, 512 MiB header dictionary) the peak resident set was 831 MiB under `GOMEMLIMIT=64MiB` and about 1.1 GiB at the default GC setting, 472 MiB for a 1.6 MB lzo bomb and 575 MiB for a 0.4 MB gzip bomb under that limit) / `ErrSyntax` |
| a UF2 file with bad magics, a payload size past 476, a block number or count that disagrees, an unknown flag, or an address that wraps | `ErrFormat` / `ErrSyntax` / `ErrAddrOverflow` |
| a Verilog hex file with a bad digit, an unterminated comment, a token wider than the word, overlapping data or an address past 2^64 | `ErrSyntax` / `ErrOverlap` / `ErrAddrOverflow` |

Every one of these has a test that asserts the refusal; the memory bomb runs under
a memory limit and asserts the refusal (the zstd bomb with no content size is
bounded by an allocation cap in its test, not a memory limit). Sizes are `int` on 32-bit
platforms, so CI runs the whole suite as `GOARCH=386` (native) and `s390x` (big
endian, under qemu). `FuzzFlatten` feeds arbitrary bytes to the parser and checks
that whatever is accepted survives the SREC and IHEX encoders byte for byte;
`FuzzIHEX`, `FuzzSREC` and `FuzzUImage` do the same for the readers (an accepted
file encodes and decodes to the same image). The corpora are committed under
`testdata/fuzz`, replayed on every run, and fuzzed 60 s each in CI. `govulncheck` runs on every push and daily.

Two fixes beyond the refusals, both found while porting:

* Intel HEX for an image in the last 64 KiB of the address space was written
  without its extended-address record (the upper half `0xFFFF` collided with the
  "unset" marker), so a loader would have put it at the bottom of memory. Records
  also no longer cross a 64 KiB boundary when the start is not aligned.
* The S-record header (S0) carries the 2-byte address the format defines, not a
  4-byte one.

## Tested against objcopy and mkimage

`differential_test.go` links a freestanding ELF with gcc and a linker script (two
`PT_LOAD` segments with a gap between them, and a `.bss` that must not be emitted),
converts it with GNU objcopy and U-Boot's mkimage, and compares:

* `-O binary` (gap filled with `0x00` and with `0xff`): byte for byte;
* `-O srec`, `-O ihex`: every byte objcopy records is at the same address in ours,
  the entry address is equal, and what we add (the gap) is the pad byte;
* `uimage` for kernel, standalone and firmware types: byte for byte, header CRC
  and data CRC included.

The input side (`differential_input_test.go`) reads what objcopy and srec_cat
write (`-O ihex`, `-O srec`, `--srec-forceS3`, `--srec-len`, raw files placed with
`--change-addresses` / `-offset`), reads back to the same bytes objcopy reads from
our files, and compares `Listing` with `mkimage -l` for six header shapes and a
multi-file image; `dumpimage` extracts our payload.

`differential_l2_test.go` covers the v0.4.0 options: the S-record (auto and S3)
and Intel HEX (objcopy mode) files are compared with objcopy's byte for byte
(S0 header aside, objcopy takes its text from the file name) for `--gap-fill`,
`--pad-to`, `-j` and `-R` with wildcards and `!`, `--change-addresses`,
`--adjust-vma`, `--set-start` and `--change-start`; the S5 count and the linear
Intel HEX are compared with srec_cat's.

`l4_differential_test.go` compares a manifest's ranges and start address with
`srec_info` (Motorola and Intel files), and a file srec_cat rewrites still
matches the manifest. `fwimg info` of a uImage prints `Listing`, which is the
`mkimage -l` comparison above.

CI installs `gcc binutils srecord u-boot-tools` and sets `FWIMG_REQUIRE_DIFF`, so a missing
tool is a failure and not a skip; elsewhere the lane skips with the reason stated.
Nothing binary is committed.

## Benchmark

Single core, process wall time, interleaved rounds, medians, against GNU objcopy
2.44 and mkimage on the same files (`internal/bench`, pinned with `taskset -c 0`).
The `uimage` row compares mkimage wrapping an already flat file with fwimg doing
the whole job from the ELF, so it is the conservative one. Linux/arm64 container
on Apple silicon, 40 rounds; the CI `bench` job prints the same table for the
Ubuntu x86-64 runner into its job summary.

| file | operation | reference | fwimg | reference / fwimg |
|---|---|---:|---:|---:|
| small (1 KiB) | `-O binary` | 450µs | 670µs | 0.7x |
| small (1 KiB) | `-O srec` | 450µs | 650µs | 0.7x |
| small (1 KiB) | `-O ihex` | 430µs | 640µs | 0.7x |
| small (1 KiB) | `-O uimage` | 3.80ms | 1.33ms | 2.9x |
| 4 MiB | `-O binary` | 1.64ms | 1.49ms | 1.1x |
| 4 MiB | `-O srec` | 12.29ms | 10.01ms | 1.2x |
| 4 MiB | `-O ihex` | 11.24ms | 9.61ms | 1.2x |
| 4 MiB | `-O uimage` | 23.17ms | 2.62ms | 8.8x |
| 32 MiB | `-O binary` | 7.04ms | 6.95ms | 1.0x |
| 32 MiB | `-O srec` | 84.76ms | 70.23ms | 1.2x |
| 32 MiB | `-O ihex` | 73.44ms | 66.04ms | 1.1x |
| 32 MiB | `-O uimage` | 176.64ms | 13.31ms | 13.3x |

On a 1 KiB file fwimg is behind objcopy by the fixed cost of starting a Go process
and the cobra command tree; that gap is tracked as an open performance issue.
The 1 KiB rows above were measured before fwimg stopped importing `debug/elf`
(v0.2.0 reads the program headers with `elfpatch.Parse` instead, which removes
`debug/dwarf`, `compress/flate` and `internal/zstd` from the process). A Go
process that does nothing already costs about as much as objcopy at this size,
and the command tree adds most of the rest. The CI `bench` job prints that floor
on the runner. The times below were measured with spf13/cobra v1.10.2, before
v0.10.0 (the CLI now imports hamadryad's cobra package, and the cobra-only
control with it), so they are not the numbers of the current binary (1 KiB,
`-O binary`, 60 rounds, Ubuntu x86-64, one core):

| objcopy | fwimg | cobra-only | hello (empty main) | fwimg minus cobra-only | noise |
|---:|---:|---:|---:|---:|---:|
| 1.626ms | 2.625ms | 2.274ms | 1.384ms | 348µs | 86µs |

What has been re-measured since is the allocation count of the control itself
(`BenchmarkRootCmd` in `internal/floor/cobraonly`: build the empty command and
run it with no arguments; allocation counts are exact under load, so the 1-minute
load of 17 on the measuring machine does not matter for them, and no time is
quoted). Measured 2026-12-04, go1.27.4, darwin/arm64 (Apple M4 Max), one
`go test -bench BenchmarkRootCmd -benchtime 2000x` run per tree:

| control | allocs/op | B/op |
|---|---:|---:|
| v0.9.7, spf13/cobra v1.10.2 | 31 | 4676 |
| v0.10.0, hamadryad v0.7.0 cobra | 14 | 2353 |

About 350µs of the gap is fwimg's own work, beyond the noise; it is tracked in
go-binfmt/fwimg#2. `internal/startup` times processes and counts page faults.

Package initialisation is not where that time goes. `GODEBUG=inittrace=1`
(package runtime) puts every init of the fwimg binary at 0 to 22µs, 45µs for the
runtime itself, and the CI ablation adds each import group to cobra-only
(Ubuntu x86-64, one core, 400 rounds, cobra-only 1.37ms): `encoding/json` 1.32ms,
`crypto/md5`, `sha1`, `sha256` and `sha512` 1.33ms, `compress/gzip` 1.32ms, fdt
and lz4 1.36ms, so each is inside the noise, with 0 to 7 more page faults. What
does add up is the work: writing the output file +240µs (the same in objcopy),
one `Flatten` +60µs and 23 faults, the fwimg library's code +30µs and 15 faults
(1.75ms for fwimg in all). Removing imports cannot close
go-binfmt/fwimg#33; the write path can.
From 4 MiB up it is even or faster, and mkimage is far slower.

The decode rows (`-I ihex` / `-I srec` to a flat binary, reading a text file
objcopy and srec_cat would read) are in the CI table. It is the `bench` job of
the CI run 45888191102 on main at `2d5d60c2d0f0` (v0.4.3), quoted as printed
(Ubuntu x86-64 runner, GNU objcopy 2.46, 60 rounds, one core, load average
1.22 at the start):

| file | operation | reference | fwimg | reference / fwimg |
|---|---|---:|---:|---:|
| small (1 KiB) | `-O binary` | 1.26ms | 2.09ms | 0.6x |
| small (1 KiB) | `-O srec` | 1.27ms | 2.05ms | 0.6x |
| small (1 KiB) | `-O ihex` | 1.25ms | 2.09ms | 0.6x |
| small (1 KiB) | `-O uimage` (mkimage: flat file in) | 2ms | 2.2ms | 0.9x |
| small (1 KiB) | `-I ihex -O binary` | 1.21ms | 2.11ms | 0.6x |
| small (1 KiB) | `-I srec -O binary` | 1.21ms | 2.1ms | 0.6x |
| 4 MiB | `-O binary` | 4.07ms | 4.46ms | 0.9x |
| 4 MiB | `-O srec` | 26.05ms | 23.38ms | 1.1x |
| 4 MiB | `-O ihex` | 24.11ms | 21.53ms | 1.1x |
| 4 MiB | `-O uimage` (mkimage: flat file in) | 33.36ms | 7.1ms | 4.7x |
| 4 MiB | `-I ihex -O binary` | 63.59ms | 39.68ms | 1.6x |
| 4 MiB | `-I srec -O binary` | 58.05ms | 39.75ms | 1.5x |
| 32 MiB | `-O binary` | 30.01ms | 30.93ms | 1.0x |
| 32 MiB | `-O srec` | 206.26ms | 157.8ms | 1.3x |
| 32 MiB | `-O ihex` | 185.48ms | 143.11ms | 1.3x |
| 32 MiB | `-O uimage` (mkimage: flat file in) | 286.31ms | 36.15ms | 7.9x |
| 32 MiB | `-I ihex -O binary` | 483.35ms | 289.91ms | 1.7x |
| 32 MiB | `-I srec -O binary` | 440.42ms | 301.2ms | 1.5x |

Reading text is faster than objcopy from 4 MiB up (1.5x to 1.7x). The rows
where fwimg is behind are the 1 KiB ones (process start, above) and
`-O binary` at 4 MiB (0.9x here, 0.92x on the run of the pull request that
mapped the input). The flat write was 0.5x and 0.6x at 4 and 32 MiB before
v0.4.2: it built a second image and truncated an existing output in place
(go-binfmt/fwimg#17). v0.4.2 streams the segments and unlinks an existing
output first, as objcopy does; v0.4.3 maps an ELF input instead of reading it.
The 32 MiB row is now even to 1.2x between runs; the 4 MiB row is behind by
about 0.3 ms, a start-up cost of the Go runtime (some 330 more page faults
than objcopy), the same one as the 1 KiB rows.

The FIT rows (v0.9.0), from the `bench` job of the CI run on the pull request
that added them (go-binfmt/fwimg#30, head `64feeef`; Ubuntu x86-64 runner,
mkimage 2025.10, 60 rounds, one core), quoted as printed:

| file | operation | reference | fwimg | reference / fwimg |
|---|---|---:|---:|---:|
| small (1 KiB) | `-O fit` (mkimage -f: ITS + flat file in) | 3.7ms | 2.76ms | 1.3x |
| small (1 KiB) | `info` (mkimage -l) | 1.7ms | 2.47ms | 0.7x |
| small (1 KiB) | `info` (dumpimage -l) | 1.7ms | 2.44ms | 0.7x |
| 4 MiB | `-O fit` (mkimage -f) | 32.43ms | 11.81ms | 2.7x |
| 4 MiB | `info` (mkimage -l) | 1.91ms | 5.31ms | 0.4x |
| 4 MiB | `info` (dumpimage -l) | 1.91ms | 5.25ms | 0.4x |
| 32 MiB | `-O fit` (mkimage -f) | 424.7ms | 59.41ms | 7.1x |
| 32 MiB | `info` (mkimage -l) | 1.98ms | 20.79ms | 0.1x |
| 32 MiB | `info` (dumpimage -l) | 2ms | 20.76ms | 0.1x |

Writing is faster. Listing was behind and grew with the file, because fwimg read
the whole file before it parsed. Since v0.9.1 it maps the file and touches the
structure only, as the references do; the cost no longer depends on the size
(v0.9.1, go-binfmt/fwimg#34, head `b467151`, mkimage 2026.10, same runner and
method):

| file | operation | reference | fwimg | reference / fwimg |
|---|---|---:|---:|---:|
| small (1 KiB) | `info` (mkimage -l) | 1.8ms | 2.6ms | 0.7x |
| small (1 KiB) | `info` (dumpimage -l) | 1.85ms | 2.72ms | 0.7x |
| 4 MiB | `info` (mkimage -l) | 1.66ms | 2.57ms | 0.6x |
| 4 MiB | `info` (dumpimage -l) | 1.69ms | 2.55ms | 0.7x |
| 32 MiB | `info` (mkimage -l) | 1.67ms | 2.5ms | 0.7x |
| 32 MiB | `info` (dumpimage -l) | 1.64ms | 2.54ms | 0.6x |

What is left is the cost of starting a Go process, which every operation pays
(`-O binary` on 1 KiB is 1.5ms against 2.6ms): go-binfmt/fwimg#33 stays open
for it, with go-binfmt/fwimg#2.

## WebAssembly and the playground (v0.8.0)

The CLI builds for `GOOS=js GOARCH=wasm` (a browser or node) and
`GOOS=wasip1 GOARCH=wasm` (wazero, wasmtime). Each release carries
`fwimg-js-wasm.wasm`, `fwimg-wasip1-wasm.wasm`, the `fwimg-wasm_exec.js` of the
toolchain that built them and `fwimg-playground.js`, the engine that runs the
CLI over an in-memory file system. The docs site has a
[playground](https://go-binfmt.github.io/docs/fwimg-playground/) that converts
a file in your browser: nothing is uploaded, input is bounded to 32 MiB.

`TestWasmSameBytesAsNative` builds the three targets and asserts the same exit
code, stdout, stderr and output bytes on every case (needs node; the wasip1
half needs wazero or wasmtime via `GOWASIRUNTIME`; `FWIMG_REQUIRE_WASM=1`
turns a missing one into a failure, as CI does).

Time against native, one core, medians of interleaved rounds
(`internal/wasmbench`; the table is produced by the `wasm-bench` CI job):

| input | operation | native | js (node) | x native | wasip1 (wazero) | x native |
|---|---|---:|---:|---:|---:|---:|
| 1 KiB | -O binary | 22.39ms | 338.14ms | 15.1 | 175.57ms | 7.8 |
| 1 KiB | -O srec | 1.65ms | 103.48ms | 62.7 | 95.83ms | 58.0 |
| 1 KiB | -O uimage | 71.85ms | 406.39ms | 5.7 | 387.67ms | 5.4 |
| 4 MiB | -O binary | 24.19ms | 367.23ms | 15.2 | 194.54ms | 8.0 |
| 4 MiB | -O srec | 18.73ms | 210.85ms | 11.3 | 192.03ms | 10.3 |
| 4 MiB | -O uimage | 77.21ms | 418.48ms | 5.4 | 476.3ms | 6.2 |
| 32 MiB | -O binary | 32.38ms | 428.08ms | 13.2 | 255ms | 7.9 |
| 32 MiB | -O srec | 138.8ms | 709.7ms | 5.1 | 862.72ms | 6.2 |
| 32 MiB | -O uimage | 107.7ms | 495.8ms | 4.6 | 628.03ms | 5.8 |

GitHub-hosted runner (PR #27, `wasm-bench` job), one core, a noisy shared
machine: the native 1 KiB `-O binary` and `-O uimage` rows (22 and 72 ms,
against 1.65 ms for `-O srec`) are runner noise, not fwimg, so the ratios of
those two rows are not to be read. Every wasm run is a process that starts
node or wazero and compiles the module (a 100 to 400 ms floor, the 1 KiB
rows); at 32 MiB wasm is 4.6x to 13x slower than native. That is an open
defect on the performance rule, not a gate. The module
is 7.1 MB (1.9 MB with `gzip -9`), built as the release builds it
(`-tags hamadryad`, `-s -w`; 7106325 bytes and 1901097 bytes on Go 1.27.4,
macOS host; the `wasm` job prints the CI figure). Without the tables it is
7082624 bytes. The `wasm-bench` and `bench` tables above were measured before
the generated help tables existed, on binaries built without them; the
`startup` and `syscalls` lanes now time the release build, and the `startup`
lane also times a row without the tables (`-tags hamadryad_notables`). Since
hamadryad v0.17.0 the tables are built in by default, so `go install` builds
the same program as the release.

What a browser user pays is not that process table: the Worker compiles the
module once and instantiates it for each conversion. `playground/bench.js` runs
the engine that way inside one node process (the `wasm-bench` job prints it
after the table). On the same runner, one core, the time until the output is
ready (`convert`'s `onOutput`) at 32 MiB is 408 ms for `-O binary`, 649 ms for
`-O srec` and 422 ms for `-O uimage`, against 566, 868 and 655 ms as a process:
the 100 to 400 ms start cost is paid once per Worker, not per conversion. What
remains is Go's own wasm code, 3.7x to 9.6x native at 32 MiB on that runner.
The two `fwimg info` runs (they hash the whole image) take about 1.5 s on a
32 MiB input; `onOutput` lets the page offer the download before they finish,
so they are off the critical path. The docs repository runs the playground in
headless Chrome in CI and compares every downloaded format with native fwimg's
bytes.

## Command-line output since v0.10.0

Since v0.10.0 the CLI uses hamadryad's cobra package, whose flag parsing follows
pflag v1.1.0: `--help` prints a literal `[=true|false]` placeholder after
each boolean flag, and the errors for a bad flag value are worded as pflag v1.1.0 words them. Scripts
that match the older text of `--help` or of those errors need the new wording.

## Development

```
go test ./...                                  # unit, CLI, fuzz-corpus replay; differential skips without Linux tools
go run ./internal/mkcorpus                     # regenerate testdata/fuzz/FuzzFlatten
go test -run '^$' -fuzz '^FuzzFlatten$' -fuzztime 60s .
go run ./internal/bench -fwimg ./fwimg
```

What comes next, lot by lot, is in [ROADMAP.md](ROADMAP.md); the format
facts each differential test asserts, with the source line they were read
from, are in [docs/spec-notes.md](docs/spec-notes.md).

Licence: BSD-3-Clause.
