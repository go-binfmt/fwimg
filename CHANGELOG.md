# Changelog

Versions are `vMAJOR.MINOR.PATCH`; below v1 a breaking change bumps the MINOR.

## v0.15.1

* `go-compressions/bzip2` v0.2.0 to v0.2.1 and `go-compressions/lzo` v0.5.0 to
  v0.5.1. The written bytes can change: lzo output is about 1.8 % larger, and
  bzip2 output differs only on some periodic blocks. Both still round-trip and
  pass the differential tests.
* CHANGELOG v0.15.0 corrected: only the checksum flags (`-F`, flags 0x2 and
  0x200) are refused because U-Boot skips exactly one checksum word per block
  and would misparse them. `--filter`, multipart files and the extra-field flag
  are refused for a different reason: they are lzop features this container
  does not implement, not a checksum-word matter.
* `cmd/fwimg/zz_hamadryad_prebuilt.go` regenerated with `hamadryad gen`.

Refs #66.

## v0.15.0

Released 2026-12-20 (go-binfmt/fwimg#71).

* `--uimage-comp lzma` and `--uimage-comp lzo`: legacy uImages with `ih_comp` 3
  (`IH_COMP_LZMA`) and 4 (`IH_COMP_LZO`, include/image.h:254-255), written and
  read with `go-compressions/xz` v0.4.1 and `go-compressions/lzo` v0.5.0 (v0.5.1 since v0.15.1) (new
  dependencies). lzma is the `.lzma` file `xz --format=lzma` writes (preset 6,
  dictionary = payload size rounded up to a power of two in 4 KiB..8 MiB, end
  marker); lzo is an lzop file with adler32 block checksums. Reading follows the
  U-Boot containers (lib/lzma/LzmaTools.c, lib/lzo/lzo1x_decompress.c:45-139)
  but refuses what the device ignores: bytes after the stream or the lzo
  terminator, a bad lzo block or header checksum, an lzma properties byte above
  224 (U-Boot refuses that one too). lzop files written with `-F` (no
  checksum) and a compressed-data checksum (flags 0x2 and 0x200) are refused,
  because U-Boot skips exactly one checksum word per block and would misparse
  them; `--filter`, multipart files and the extra-field flag are refused as
  unsupported lzop features (corrected in v0.15.1); lzop's default, `-1` to `-9`, `-n`, `--crc32` and a pipe are
  read. A stated size or block size past `--max-size` is refused before decoding;
  a bomb is `ErrTooLarge`, damage `ErrSyntax`. Differential tests against
  `xz --format=lzma` (byte-identical, plus `xz -d`) and `lzop` (`-t`, `-dc`, and
  reading lzop's own file), bomb tests under a memory limit, fuzz corpus entries.
* A 32-bit `int` overflow in the lzo block scratch size is refused (`ErrTooLarge`)
  instead of panicking.
* `README.md` and the zstd entry below no longer say nothing is allocated for a
  refusal; the zstd bomb with no content size is checked by an allocation cap.
* CI installs `xz-utils` and `lzop` for the differential lane.

## v0.14.0

Released 2026-12-19 (go-binfmt/fwimg#68).

* `--uimage-comp zstd`: a Zstandard-compressed legacy uImage (`ih_comp` 6,
  `IH_COMP_ZSTD`, include/image.h:257), written and read with
  `github.com/klauspost/compress/zstd` v1.21.0 (new dependency). One frame, one
  encoder goroutine, `SpeedBestCompression`, content checksum on, the content
  size recorded: reproducible. Reading, `info` and `verify` decode it under the
  `--max-size` bound (a declared content size past the bound is refused before
  decoding; the decoder's memory and window are capped at `max(bound, 1 MiB)`;
  a bomb is `ErrTooLarge`, a damaged frame `ErrSyntax`). U-Boot decodes only
  the first frame and ignores what follows (lib/zstd/zstd.c:36-55); a payload
  carrying a second frame or trailing bytes is refused here rather than shown
  as something the device would not load. Differential tests against
  `mkimage -C zstd` (header bytes, listing) and `zstd -d` / `zstd -19`, a bomb
  and window test under a memory limit, fuzz corpus entries, and a wasm
  same-bytes case.
* CI installs `zstd` for the differential lane.

## v0.13.0

Released 2026-12-19 (go-binfmt/fwimg#65).

* `--uimage-comp bzip2`: a bzip2-compressed legacy uImage (`ih_comp` 2,
  `IH_COMP_BZIP2`, one `BZh9` stream written by `go-compressions/bzip2` v0.2.0,
  reproducible). Reading, `info` and `verify` decompress it under the
  `--max-size` bound (`compress/bzip2` behind a limit reader; a bomb is
  `ErrTooLarge`, a damaged stream `ErrSyntax`). Differential tests against
  `mkimage -C bzip2` (header bytes) and `bzip2 -d` (round trip), a bomb test
  under a memory limit, fuzz corpus entries, and a wasm same-bytes case.
* `internal/bench`: a `-bzip2` flag adds the bzip2 row (`bzip2 -9 -kf` as the
  reference).

## v0.12.1

Released 2026-12-18. Dependency update, no API or CLI change
(go-binfmt/fwimg#61).

* hamadryad v0.17.0 to v0.18.0, whose only change pre-sizes the flag lists
  (go-hamadryad/hamadryad#56): fewer start-up allocations, same output.
* `cmd/fwimg/zz_hamadryad_prebuilt.go` regenerated with `hamadryad gen`: the new
  input hash and the flag plans v0.18.0 records.
* `tools/vulngate`: fleettools v0.233.0 to v0.238.0 (go-binfmt/fwimg#58,
  go-binfmt/fwimg#59).

## v0.12.0

Released 2026-12-14.

* `go install github.com/go-binfmt/fwimg/cmd/fwimg@latest` builds the same
  program as the release binaries: the pre-built `--help` and `--usage` tables are
  compiled in by default (hamadryad v0.17.0). `-tags hamadryad_notables` leaves
  them out. `-tags hamadryad` is no longer needed for the tables; it only selects
  the generated-tables test.
* `cmd/fwimg/zz_hamadryad_prebuilt.go` regenerated with hamadryad v0.17.0. The CI
  start-up benchmark compares against a `hamadryad_notables` build.
* Dependencies: hamadryad v0.16.3 to v0.17.0 (go-binfmt/fwimg#57).

## v0.11.2

Released 2026-12-12. Security and dependency release; no API or CLI change
(go-binfmt/fwimg#52).

* Go 1.27.5 for the module, vulngate and every CI and release build. The release
  binaries carry the patched standard library (GO-2026-7037, GO-2026-7038,
  reachable through `Decode`, GO-2026-7039, GO-2026-7049, GO-2026-7051 and
  GO-2026-7052).
* hamadryad v0.15.0 to v0.16.3; the generated tables differ only by their input
  hash.
* `tools/govulncheck` and `tools/vulngate` updated.

## v0.11.1

Released 2026-12-10. Dependency update, no user-visible change
(go-binfmt/fwimg#54).

* hamadryad v0.11.0 to v0.15.0; the `cobra` package fwimg uses is unchanged and
  the generated tables are identical apart from the `InputHash` line.
* `hamadryad gen` no longer writes a `.genlock` file into the package, so
  `*.genlock` is dropped from `.gitignore`.

## v0.11.0

Released 2026-12-07. Faster start-up for the release binaries
(go-binfmt/fwimg#53).

* The command tree's `--help` and `--usage` tables are generated at compile time
  (`hamadryad gen`, hamadryad v0.11.0). The 15 release artifacts, both wasm
  binaries included, are compiled with `-tags hamadryad`, which embeds them
  (+32 KiB).
  `--help` allocations: 512 to 198; `--help` wall time -2.97 % (p=0.004).
* A build without the tag still works; the README shows the `go install` line
  with it.
* CI vets, tests (with `-race`), measures start-up, benchmarks and checks the
  wasm size on the tagged build, plus an untagged start-up row.
* README: cobra-only control re-measured (go-binfmt/fwimg#51).
* Dependencies: fdt v0.1.0 to v0.1.2 (go-binfmt/fwimg#37).

## v0.10.0

Released 2026-12-04.

* The CLI is built on `github.com/go-hamadryad/hamadryad/cobra` and `/pflag`
  v0.7.0 (same cobra API) instead of `spf13/cobra`, `spf13/pflag` and
  `inconshreveable/mousetrap`, which leave `go.mod` (go-binfmt/fwimg#50).
  Start-up allocations: `--version` 258 to 155, `--help` 690 to 512.
* Visible differences: `--help` shows boolean flags with `[=true|false]`; flag
  error messages follow the pflag v1.1.0 wording. Exit codes are unchanged (59
  cases compared).

## v0.9.7

Released 2026-12-04. UF2 warning follow-up: option wording and a test of the
final address (go-binfmt/fwimg#48).

## v0.9.6

Released 2026-12-04.

* `-O uf2` warns when it drops an explicit `--entry`, `--set-start`,
  `--change-start`, `--change-addresses` or `--adjust-vma` start address
  (go-binfmt/fwimg#47); the docs say UF2 carries no start address
  (go-binfmt/fwimg#46).
* CI reads its pinned tools from a `tools/` side module (go-binfmt/fwimg#44).

## v0.9.5

Released 2026-11-29.

* `info` and `verify` are built only when the command line can reach them
  (go-binfmt/fwimg#43).
* Studies in CI: the cost of the 1 KiB output write by file system and by way of
  creating it (`write-ab`, go-binfmt/fwimg#41); the cobra start-up cost split into
  binary and tree construction (`cli-split`, go-binfmt/fwimg#42).

## v0.9.4

Released 2026-11-29. elfpatch bumped to v0.6.2, timed and traced against v0.6.1
and v0.9.3 (go-binfmt/fwimg#40).

## v0.9.3

Released 2026-11-29. Start-up gap by import: the ablation rows, inittrace and
README show that package `init` is not the cause (go-binfmt/fwimg#38).

## v0.9.2

Playground engine (go-binfmt/fwimg#29); no change to the CLI or the library.

* `playground/engine.js`: `convert` takes an optional `onOutput` callback, called
  with the conversion's result before the two `fwimg info` runs, which hash the
  whole image (several times the cost of the conversion on a large input). The
  page can offer the download while they run. `FwimgEngine.env` sets the Go
  program's environment.
* Fix: `convert` rejected when the output was above the 32 MiB input limit (a
  flat binary across an address gap, 64 MiB in the benchmark fixture), because
  the output is read back with `info`; such an output is now returned without
  the read-back.
* Fix: `engine.js` threw when loaded with `importScripts` in a browser Worker
  (it referenced `module` and `exports` without testing for them); found by the
  new headless-Chromium test.
* `playground/bench.js` and a step of the `wasm-bench` job: the module compiled
  once and run in one node process, as the Worker runs it. It shows that the
  4.6x to 13x of the process table is mostly node start and module compile,
  paid once per Worker in a browser, not per run.
* The docs playground has a headless-Chromium end-to-end test (go-binfmt/docs).

## v0.9.1

* `fwimg info` and `verify` on a FIT no longer read the whole file: the file is
  mapped (or, where there is no mapping, read through `ParseFITReader`), so only
  the structure is touched, as `mkimage -l` does (go-binfmt/fwimg#33).
* Library: `ParseFITReader(io.ReaderAt, size)`, `(*FIT).ReadData`,
  `FITImage.Size` and `FITImage.StoredSize`. External data is read lazily, one
  image at a time, by `Verify`.
* Architecture names follow U-Boot `boot/image.c` (26 rows, tested against a
  vendored copy of the table); `FITArchName` and the uImage names share it.
  Code 27 (loongarch) stays as a documented extension.
* CI builds mkimage 2026.10 from the U-Boot tag; the differential cases that need
  `-E` run, and a skip on CI fails the job.

## v0.9.0

FIT, the Flattened Image Tree (ROADMAP lot L7), on go-binfmt/fdt v0.1.0:

* `fwimg -O fit`: the program of an ELF (or any input) as the kernel of a FIT,
  with `--fit-hash` (crc32, sha1, sha256, sha384, sha512; default sha256),
  `--fit-add TYPE[@LOAD]:FILE` for a device tree, ramdisk, firmware, script or
  loadable, one configuration naming them all, and `--time`. `--fit-external`,
  `--fit-align HEX` and `--fit-position` lay the data out after the device tree
  as `mkimage -E`, `-B` and `-p` do; the tree is compared (properties sorted)
  and the data store byte for byte against mkimage in a differential test.
* `fwimg info FILE` lists a FIT as `mkimage -l` does (compared against it for
  every image type); `--json` describes it with sizes and hashes, no data.
* `fwimg verify FILE` checks every hash node of a FIT (crc32, sha1, sha256,
  sha384, sha512, md5), without `--manifest`; `--require-hash` refuses an image
  with no hash; signature nodes are refused unless `--allow-signatures`, since
  signatures are not checked (signing is out of scope).
* Library: `WriteFIT`, `AppendFIT`, `ParseFIT`, `(*FIT).Verify`, `(*FIT).Listing`.
  The reader bounds every external extent by the file, refuses overlap, a
  position inside the structure, `load + size` wrapping, a hash node without an
  algorithm or value, and names that differ only by a unit address; one
  regression test per FIT CVE of docs/spec-notes.md section 6. `FuzzFIT` runs in
  CI with a committed corpus.
* `Detect` returns `fit` for a devicetree magic.

## v0.8.1

* The flat-binary write has a byte budget of its own (`writeFlat`): it hands the
  writer at most the `--max-size` limit (default 256 MiB) and then refuses with
  `ErrTooLarge`, independently of the `CheckFlat` refusal made before it. With
  only `CheckFlat` guarding it, one wrong comparison turned the "distant
  segments" refusal case into a file as long as the distance between two
  segments (a 227 GiB file measured on a developer's disk, which then filled).
* `fwimg` removes the output file when writing it fails, instead of leaving the
  partial file.
* Tests: the budget is asserted without `CheckFlat` in front of it, against a
  sink that only counts bytes; the partial-file removal is asserted.

## v0.8.0

WebAssembly (ROADMAP lot L6):

* `GOOS=js GOARCH=wasm` and `GOOS=wasip1 GOARCH=wasm` builds of the CLI, in CI
  and attached to the release (`fwimg-js-wasm.wasm`, `fwimg-wasip1-wasm.wasm`,
  with the matching `fwimg-wasm_exec.js`).
* `playground/engine.js` (release asset `fwimg-playground.js`): runs the
  CLI in a browser or node over an in-memory file system; input bounded to
  32 MiB, `--max-size` defaulting to 128 MiB, a new instance per run.
* A same-bytes test, wasm against native (exit code, stdout, stderr, output
  bytes), under node and a wasip1 runtime (wazero); required in CI.
* `internal/wasmbench`: wasm against native timings at 1 KiB, 4 MiB, 32 MiB.
* A client-side playground on the go-binfmt docs site.

The js module is 7.2 MB (1.9 MB with gzip -9). Measured on a CI runner, wasm
is 4.6x to 13x slower than native at 32 MiB (README, "WebAssembly and the
playground"); that gap is an open performance defect, not a gate.

No change to the CLI or the library.

New formats (ROADMAP lot L5):

* `--uimage-comp none|gzip|lz4`: a compressed uImage (`ih_comp` 1 gzip, 5 lz4;
  the CRCs cover the compressed bytes; the gzip stream is reproducible).
  Reading one decompresses it, bounded by `--max-size`.
* `-O uf2` with `--uf2-family NAME|NUMBER`, and `-I uf2`.
* `-O verilog` with `--verilog-data-width 1..8` and `--verilog-endian`, and
  `-I verilog`.
* `info`, `verify` and the JSON manifest cover the three; the manifest schema
  lists `uf2` and `verilog` as formats (schema version unchanged).
* Library: `EncodeUF2`, `DecodeUF2`, `VerifyUF2`, `EncodeVerilog`,
  `DecodeVerilog`, `CompressPayload`, `DecompressPayload`, `UF2Families`,
  `ParseUF2Family`, `Image.Family`, `FormatUF2`, `FormatVerilog`.

Behaviour change: a uImage whose payload is not a valid gzip stream is now
refused with `ErrSyntax` (it used to be read as raw bytes).

Quality: fuzz targets `FuzzUF2`, `FuzzVerilog`, `FuzzUImageComp` with committed
corpora; bomb tests under a memory limit; CI differential lanes against mkimage
(compressed headers), `uf2conv.py` and objcopy (`-O verilog`), required (a
missing reference tool fails the lane); bench rows against the same tools.
