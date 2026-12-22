# FIT signing and signature verification — design note

Status: **design accepted**, decisions of 2026-12-21 in §8; no code yet. The
bounds of §6.4 marked "(proposed)" remain undecided. It answers ROADMAP L7 "signing (a design note
first)". Today fwimg parses the names of signature nodes, checks image hashes,
and refuses a FIT that carries a signature (`ErrFITSignature`, fit.go:35)
unless the caller passes `AllowSignatures`, which skips the signature without
checking it (fit.go:676-740).

Every statement is one of three kinds: **read** (a citation follows),
**measured** (§9 gives the set-up) or **inferred** (said so).

## Sources

| Tag | Source | Revision |
|---|---|---|
| [fitspec] | Flat Image Tree specification, <https://fitspec.osfw.foundation/>, read in its source, `github.com/open-source-firmware/flat-image-tree`, `source/` | `768a54b3a88265a42c50e1df91e7c4ca00df596c` (v1.0-21) |
| [uboot] | U-Boot, `git.u-boot-project.org/u-boot/u-boot.git`: the format's reference implementation, read for file-format and interoperability facts only | `901903cd41243df6d3c0a724cfe50d504e87ec3b` |
| [review] | security review of this note's first version, go-binfmt/fwimg#69 | 2026-12-19 |

Short names: `fit-sig` = boot/image-fit-sig.c, `host` = tools/image-host.c,
`ch5`/`ch7` = chapter5-source-file-format.rst / chapter7-security.rst.

**Not opened:** U-Boot's `lib/rsa/rsa-keyprop.c` and `rsa-mod-exp.c`.

**Licence.** U-Boot is GPL-2.0; fwimg and fdt are BSD-3-Clause. U-Boot was read
for file-format and interoperability facts. This note copies and paraphrases
none of its code, and an implementation must be written from [fitspec] and from
the facts stated here, not from U-Boot's files open beside the editor.

---

## 1. Scope

**Verify first, sign second.** A verifier can be judged against signatures
that mkimage makes today, and against forged files. A signer written first
would have only itself to agree with, and fwimg could write something it
cannot check.

**Configuration signatures are the only security boundary.**

- An image signature covers the image data and nothing else (fit-sig:107-136).
  Its load address, its type and the configuration that selects it stay free.
  An attacker can combine individually signed images from different releases:
  [fitspec] calls this mix-and-match (ch7:72-83).
- A configuration signature covers the configuration node, every image node it
  names and their hash nodes. The data is covered through the hashes.

So fwimg verifies and writes configuration signatures. An image signature
never makes a FIT acceptable. They are not checked (decision Q1, §8).

**Rollback is out of reach.** An old FIT with a valid signature stays valid.
The note does not claim otherwise and the CLI must not say "safe", only which
configuration was verified by which key.

---

## 2. Which bytes are signed

### 2.1 Node list

Built from the selected configuration, never from the file's `hashed-nodes`
(ch7:126-158; fit-sig:361-431):

1. the root node and the configuration node;
2. each image that a property of the configuration names;
3. in each of those images, the hash, cipher, dm-verity and OS-request
   sub-nodes, as defined below.

A configuration property names images unless it is `description`, `compatible`,
`cmdline` or `load-only`. Any other property that is not a non-empty string
list, or that names a missing image, must make the signer refuse and the
verifier reject (ch7:156-158). fwimg cannot reuse `fitRefProps` (fit.go:108)
here: it lists the known image properties, so an unknown one would escape the
check instead of failing it.

**The kind of a sub-node.** One function gives each direct sub-node of an image
exactly one kind. Names are compared byte for byte, with case.

| Kind | Predicate | Listed |
|---|---|---|
| hash | the name starts with `hash` (ch5:1044-1046 says tools use the `hash` prefix; the only example name, `hash-1`, is at ch5:447) | yes |
| cipher | the name is exactly `cipher` | yes |
| dm-verity | the name is exactly `dm-verity` and the image's `type` is `filesystem` | yes |
| OS request | `compatible` holds a string that starts with `vbe,` | yes (Q2) |
| refused | any other name starting with `cipher`; `dm-verity` in an image of another type; a `compatible` starting with `vbe,` on a name of another kind, `signature*`, `logo` or `os-info` | the configuration is rejected, and not signed |
| unlisted | everything else: image-level `signature*`, `logo`, `os-info`, unknown names | no |

The "refused" row holds the names whose kind [fitspec] leaves open (§2.4) and
the names that it forbids for a request node (ch5:1043-1048). Refusing them
means no file can be read in two ways.

**One predicate, every consumer.** The list builder, the hash check, the rule
on strong hashes (§4.1), decryption if it is ever added, and the signer all
call this function. If two of them disagreed by one character, a hash node
could satisfy §4.1 without being signed. A test walks a table of names and
checks that the hash checker uses exactly the hash nodes the list contains.

**What an unlisted node is worth.** A direct child of a listed node has its
name signed, because its BEGIN_NODE token is (§2.2). Its properties and
everything below it are **not** signed. That holds for an unlisted sub-node of
a listed image, for a child of a hash node and for the signature nodes
themselves. The verified result never exposes any of them. It can give the
names of the unlisted sub-nodes, under a heading that says they were not
verified.

### 2.2 Bytes

Walking the structure block in file order (ch7:160-192):

| Token | Signed when |
|---|---|
| BEGIN_NODE, END_NODE | the node or its parent is in the list |
| PROP (token, length, name offset, value, padding) | its node is in the list and it is not a data property |
| NOP | the containing node is in the list |
| END | always |

Data properties are `data`, `data-size`, `data-position`, `data-offset`
(fit-sig:467-472). Then come the first *n* bytes of the strings block, where
*n* is the size in `hashed-strings` (ch7:194-204). The digest of the
concatenation is what is signed.

Consequences, inferred from the table and important for the API:

- **Not signed:** the DTB header, memory reservations, the properties of
  `/images` and `/configurations` (so **`default` is not signed**), every
  property of a signature node, other configurations and unreferenced images.
- **The four data properties are unsigned in every listed node**, not only in
  images. They are read from image nodes, as unauthenticated input (§2.3), and
  never from a root, configuration, hash, cipher, dm-verity or request node.
- **Name offsets are signed**, so a signature depends on the order of the
  strings block. Parsing and re-marshalling a signed FIT may break it. A
  verifier must hash the file's own bytes, not a re-encoding.
- **No length or separator** stands between regions. A verifier must apply the
  structural checks of §3 rather than treat the digest as proof of structure.

### 2.3 External data

The data properties are excluded from the signed bytes (§2.2). Measured: the
same rule verifies the embedded and the `-E` form. It follows that the position
and size of external data are **unauthenticated input**. Only the image hash
binds the bytes, so verification is incomplete until every referenced image has
been hashed.

### 2.4 Where [fitspec] leaves a choice, and what fwimg decides

| Point | [fitspec] | Decision |
|---|---|---|
| OS-request nodes | signed, no fallback to the older list (ch5:1161-1173) | listed; verification fails closed and the signer refuses (Q2) |
| Non-image properties | `description`, `compatible`, `cmdline`, `load-only` | the specification |
| Name of a missing image | reject (ch7:156-158) | reject |
| ECDSA P-256 value | 32 bytes (ch5:540) | 64 bytes, R then S: the length of the files in use (measured) |
| Cipher sub-node | "any cipher sub-nodes", example `cipher-1` (ch7:139) | no match rule is given, so only the node named exactly `cipher`, the name the files in use carry, is listed; `cipher-1` and the like are refused |
| dm-verity sub-node | in `filesystem` images (ch7:140-141) | listed in `filesystem` images, refused elsewhere |

### 2.5 Proof, byte for byte

Three independent oracles, weakest dependency first:

1. **Digest recovery.** An RSA PKCS#1 v1.5 signature made by `mkimage -k`
   opens with the public key to the digest mkimage computed. If ours is equal,
   the region is the same. This needs no other verifier and says exactly
   which side is wrong. ECDSA and PSS give only yes or no.
2. **`fit_check_sign`** on FITs that fwimg signs. Each positive case uses a DTB
   written by `mkimage -K … -r` and is paired with a **negative control**: one
   bit of a signed property flipped, which must fail.
3. **fwimg verifies what mkimage signs**, over the matrix algorithm × embedded,
   `-E`, `-E -p`, `-E -B` × one or several images and configurations.

CI builds U-Boot v2026.10 but installs only `mkimage` and `dumpimage`
(.github/actions/uboot-tools/action.yml). `fit_check_sign` has to be added
there. It is built when `CONFIG_FIT_SIGNATURE` is set (tools/Makefile:67); that
the existing `tools-only` build sets it is inferred, and PR 4 has to prove it.

Equality of whole files with mkimage is **not** a goal: the signature node
records the signer's name and version.

---

## 3. Trust: what comes from the caller, what comes from the file

| Property in the file | Use allowed |
|---|---|
| `hashed-nodes` | none; not even a diagnostic that could pass for a check |
| `hashed-strings` | the size only, after checks: exactly two cells, offset 0, size inside the strings block, last byte NUL, and every name used in the signed region lies inside it. **Absent or shorter is a rejection**: property names would be unsigned. Offset 0 is stricter than [fitspec], which says "normally 0" (ch7:197-199): the specification signs the first *n* bytes of the block (ch7:194-204), and with another offset the signed bytes would not be that prefix |
| `algo`, `padding` | must **equal** what the caller bound to the key; never selects an algorithm |
| `key-name-hint` | order in which keys are tried; never grants trust |
| `required` | none in a FIT; in a control DTB, §5.3 |
| `default` | a choice of configuration that nobody signed; used only when the caller asks for it, and reported |
| `data-*` | in image nodes only: bounded, then trusted only through the image hash |

Structural refusals before any cryptography:

- `@` in the name of **any node of the tree**, listed or not: a unit address
  lets two nodes answer to one name, and the node with the `@` need not be a
  listed one;
- `/` in a node name: a path would be ambiguous;
- a root that is named or not alone, bytes after END;
- two nodes with one name under one parent, or **two properties with one name in
  one node**: which of them counts would depend on the reader;
- header ranges: `totalsize` larger than the input, a block outside
  `totalsize`, structure and strings blocks that overlap;
- a referenced image with no hash node, or whose hashes are all weak (§4.1).

Lookups use exact names. `fdt.Node.Child` and `Lookup` let `kernel` match
`kernel@1`, which the verifier must not do; fwimg already has
`exactChild` (fit.go:401) and a test must keep the verifier on it.

**One walk, not two parsers.** A single walk over the raw bytes yields the
nodes, the properties and their offsets. Every decision of the verifier (which
configuration, which images, which kinds, every value it returns) reads that
result, and the digest covers the ranges of that same result. The tree that
`fdt.Parse` built for `FIT` is not consulted: if two parsers read the same
bytes, one can accept what the other hashes differently.

**Fail closed.** No trusted key is an error, not a success.

**The result carries everything a caller needs** (§6.2): images, their roles and
their signed properties. A caller that gets a bare `nil` error and then looks
up `default`, `load` or `cmdline` in the unverified `FIT` reopens the hole.

**Data leaves after its digest matched, never before.** A stream hashed while
it is handed out gives the caller bytes nobody has checked yet. So image data
is copied into memory owned by fwimg, up to a limit the caller sets; the copy
is hashed; only then is it returned. It is hashed again at that point even
though verification hashed it once, because a file can change between two
reads. The CLI, when it extracts to disk, writes a temporary file and renames
it after the match.

---

## 4. One test per failure class

Each class is a Go test that builds the file, asserts **which** error is
returned, and has two controls:

- **positive:** the same file before tampering verifies;
- **witness:** a small verifier that exists only in the test and has only the
  fault of that row **accepts** the tampered file. Without it, a test can pass
  because the file is broken for another reason.

| Class | Refusal the test proves | Witness |
|---|---|---|
| the file chooses what is covered | the genuine node moved to `/images/x/kernel`, `hashed-nodes` edited to name it, another image put at `/images/kernel`: digest mismatch | takes the list from `hashed-nodes` |
| signature not bound to the configuration that boots | `conf-1` stays; `conf-2` is added with a copy of its signature node and names a **different image**; `default = "conf-2"`. Asked for `conf-2` or for the default: digest mismatch. Pinned to `conf-1`: still verifies | takes the list from the copied node, which still names `conf-1`, then returns what `default` names |
| malformed tree | second root, named root, bytes after END: `ErrSyntax` before any digest | takes the first root, does not look at its name or past its END_NODE |
| ambiguous name | `kernel` plus `kernel@1` with other data, and `kernel@1` alone: refused by name | looks nodes up without their unit address |
| the hashed region can lie outside the file | `totalsize` larger than the input; strings offset + size beyond `totalsize`; `hashed-strings` absent, truncated, offset not 0, size past the block; signature of wrong length, empty; missing `algo` | none |
| downgrade by format | with a trusted key given, a uImage, raw binary or unsigned FIT is an error, never "nothing to check" | treats "no signature node" as success |
| `load` and `entry` used from a structure nobody authenticated | `load` changed in a signed FIT: digest mismatch, and no API path returns the changed value as verified (§6.2). Ranges too: external data outside the file, overlapping or wrapping; `load` + size wrapping | none |

fwimg loads and executes nothing, so the rule of §3 that data leaves only after
its digest matched is its equivalent of "verify before use". The legacy header
stays where spec-notes §6 puts it.

Beyond the list, these forged cases define a minimum set: fake root, image
cloned, oversized `totalsize`, corrupted signature, `hashed-strings` out of
range, external data out of range. They are built in Go from their description.

### 4.1 Weak hashes

The signature protects an image's data only as well as the image's hash does.
crc32 and crc16-ccitt are checksums, and collisions are known for md5 and sha1,
so in a verified configuration each image needs at least one of sha256, sha384,
sha512, in a node that the predicate of §2.1 lists. **All** hash nodes present
are checked: a wrong crc32 beside a right sha256 is still an error.

---

## 5. Algorithms and keys

### 5.1 Algorithms

| `algo` | Go standard library | Deterministic | Evidence |
|---|---|---|---|
| `<hash>,rsa2048/3072/4096`, PKCS#1 v1.5 | `rsa.VerifyPKCS1v15`, `SignPKCS1v15` | yes | 2048 measured, others read (lib/rsa/rsa-verify.c:602-618) |
| same with `padding = "pss"` | `rsa.VerifyPSS`, `SignPSS` | no, random salt | 2048 measured, salt = digest length |
| `<hash>,ecdsa256` | `crypto/ecdsa`, P-256 | RFC 6979 possible | measured, value 64 bytes |
| `<hash>,ecdsa384` | P-384 | same | measured, 96 bytes |
| `<hash>,secp521r1`, also `ecdsa521` | P-521 | same | alias measured, 132 bytes |

- `<hash>` is sha1, sha256, sha384 or sha512 (boot/image-sig.c:16-54). New
  signatures use sha256 or stronger and the signer refuses sha1; sha1 is
  accepted when verifying only if the caller binds it to the key (Q3).
- fwimg writes `secp521r1`, the name the files in use carry (measured), and
  reads both names (tools/image-sig-host.c:86-99).
- ECDSA values are R then S, big-endian, each left-padded with zero bytes to
  the field width. For P-521 that is 66 bytes each, 132 in all, and the top
  seven bits of each half are zero. Go signs in ASN.1, so fwimg converts. A
  value of any other length is refused, and so is an R or S that is 0 or not
  below the group order, before any ASN.1 is built.
- If (R, S) verifies, so does (R, N−S). This is harmless as long as a signature
  is never used as an identity. fwimg does not: no cache, deduplication or
  log key may be derived from a signature value.
- PSS verification requires salt length = digest length, what the files in use
  carry; any other length is refused. No known file is lost by it.
- No other scheme has an algorithm name in the opened sources. fwimg invents
  none, post-quantum included.

**Deterministic output.** fwimg's rule is same input, same bytes. PKCS#1 v1.5
satisfies it. `(*ecdsa.PrivateKey).Sign` follows RFC 6979 when its random source
is nil (Go 1.27.5, crypto/ecdsa/ecdsa.go:319-335), so that is the default with
an in-memory key; a verifier checks it like any other ECDSA signature
(inferred, proved in PR 4). That meaning of nil belongs to `*ecdsa.PrivateKey` alone: the
`crypto.Signer` interface does not promise it. So fwimg passes nil **only** to
that type. Every other signer, and every PSS signature, gets
`crypto/rand.Reader`. PSS is random and the documentation says so. A token or
agent decides for itself: the promise then does not hold, and the manual says
that too. The signing time comes from `SOURCE_DATE_EPOCH`, as the FIT timestamp
does.

### 5.2 Private keys

- The library takes a `crypto.Signer` and nothing else. An HSM, a KMS or an
  agent needs no support from fwimg.
- The CLI takes the **path** of a PEM file (PKCS#8, PKCS#1 or SEC 1). No key,
  passphrase or PIN on the command line or in the environment. An encrypted
  PEM is refused with an explanation.
- The file holds one key: a second key block or anything but white space after
  the block is refused. The `EC PARAMETERS` block that some tools write before
  a SEC 1 key is the one exception.
- A key file readable by group or others is refused on Unix. The mode is read
  from the **opened descriptor**, not from the path, so the file checked is
  the file read.
- **A missing or unusable key is an error and no file is written.**
- After signing, fwimg runs its own verifier on the result with the public half
  before writing. This also catches a token that returned the wrong key's
  signature.

### 5.3 Public keys

A trusted key is a public key **with** its hash and padding. Sources: PEM
`PUBLIC KEY` or `CERTIFICATE`, one block per file, nothing after it. A
certificate is only a container: its dates and chain are ignored, and the
manual says so.

RSA keys: modulus of exactly 2048, 3072 or 4096 bits; exponent odd, at least 3
and at most 2³¹−1. The last limit is ours: `rsa,exponent` in a control DTB is
64 bits wide while `rsa.PublicKey.E` is an `int`, so the value is checked as
`uint64` **before** it is converted, and every build refuses the same keys.

A control DTB keeps keys under `/signature`. Measured layout: node
`key-<name>` for RSA and `<name>` without the prefix for ECDSA, with `algo`,
`key-name-hint`, `required`, then for RSA the modulus and precomputed values,
for ECDSA the curve and point. Two uses, in separate PRs: **read** it, so that
"would this board accept this FIT?" can be asked, and **write** it, as
`mkimage -K` does. Reading comes first; writing is a later, separate
command (Q4).

**Reading it must never be more lenient than the policy it holds.** The DTB is
the caller's trusted input, and it supplies the policy as well as the keys:

- Every key with `required = "conf"` must have signed, unless `/signature` has
  `required-mode = "any"` (format fact, fit-sig:664, 691-697, 706-730). fwimg
  takes the mode from there. Absent or `all` means all; another value is an
  error.
- No key with `required = "conf"` is an error.
- A key with `required = "image"` is an explicit error, `ErrFITImageKey`, that
  names the key (decision Q1). A DTB holding **only** such keys would otherwise
  look empty. A DTB holding **both** kinds fails too. That is not stated by Q1
  itself: it is derived from it and from the fail-closed rule of Q2. The policy
  asks for an image signature check that fwimg does not make (Q1), so an answer
  of yes would be weaker than the policy.
- A key with no `required` is not trusted. It is listed as ignored.
- One public key in two required nodes with different `algo` is an error: the
  board asks for two signatures and §6.2 counts keys.
- Padding is not a property of the key there (§3). fwimg assumes PKCS#1 v1.5;
  for a board that uses PSS the caller says so.
- `rsa,num-bits` must equal the bit length of the modulus and the size in
  `algo`. `rsa,n0-inverse` and `rsa,r-squared` are derived values that fwimg
  does not use. A wrong one would make the board fail, so they are recomputed
  and a difference is an error.

A yes still depends on how the board's firmware was built, which the DTB does not
say. The output therefore reads "signed as this control DTB requires", not "this
board will boot it".

---

## 6. Where it goes

### 6.1 go-binfmt/fdt

Knows bytes, not trust. `Parse` gives no offsets, so a strict walk over the raw
blob is missing. It serves both the decisions and the digest (§3):

```go
// Region is a half-open byte range of a blob.
type Region struct{ Off, Len int }

// RawTree is a blob as it is laid out: nothing normalised, offsets kept.
type RawTree struct {
	Root    *RawNode
	Strings Region
}

type RawNode struct {
	Name     string
	Props    []RawProp
	Children []*RawNode
	// unexported: ranges of its tokens
}

type RawProp struct {
	Name    string
	NameOff uint32
	Value   []byte // aliases the blob
}

// ParseRaw walks blob once. It refuses what Parse may tolerate: see below.
func ParseRaw(blob []byte) (*RawTree, error)

// RegionSelect says which tokens Regions keeps.
type RegionSelect struct {
	Nodes      []*RawNode // nodes of this tree, so nothing is looked up twice
	SkipProps  []string   // property names left out
	MaxRegions int        // 0: a safe default
}

// Regions returns the selected ranges of the structure block, in file order,
// adjacent ones merged.
func (t *RawTree) Regions(s RegionSelect) ([]Region, error)
```

`ParseRaw` refuses anything but one unnamed root, bytes after END inside the
structure block, duplicate node names under one parent, duplicate property
names in one node, `/` in a name, and the header ranges of §3. `Regions`
refuses a node of another tree. The ban on `@` belongs to fwimg: a device tree
in general uses unit addresses.

### 6.2 go-binfmt/fwimg

```go
type FITPadding int // PKCS1v15, PSS

// FITTrustedKey binds a public key to the only scheme it is accepted with.
type FITTrustedKey struct {
	Name    string           // compared with key-name-hint, for ordering only
	Public  crypto.PublicKey // *rsa.PublicKey or *ecdsa.PublicKey
	Hash    crypto.Hash
	Padding FITPadding // RSA only
}

// FITPolicy says what to trust. Its zero value accepts nothing.
type FITPolicy struct {
	Keys       []FITTrustedKey // empty is an error
	AnyKey     bool            // one key is enough; default: every key must have signed
	Config     string          // the configuration to verify
	UseDefault bool            // take the file's unsigned default instead of Config
}

// FITPolicyFromControlDTB reads keys and required-mode (§5.3).
func FITPolicyFromControlDTB(dtb []byte, pad FITPadding) (FITPolicy, error)

// VerifySignature checks the signatures and the image hashes of one
// configuration.
func (f *FIT) VerifySignature(p FITPolicy) (*VerifiedFIT, error)

// VerifiedFIT holds what was verified, and nothing else of the file.
type VerifiedFIT struct{ /* unexported */ }

func (v *VerifiedFIT) Config() string          // its name
func (v *VerifiedFIT) ConfigFromDefault() bool // nobody signed that choice
func (v *VerifiedFIT) Cmdline() (string, bool)
func (v *VerifiedFIT) Compatible() []string
func (v *VerifiedFIT) Matches() []FITKeyMatch  // which key signed, with which hash
func (v *VerifiedFIT) Images() []VerifiedImage // in configuration order
func (v *VerifiedFIT) NotVerified() []string   // paths of unlisted sub-nodes: names only
func (v *VerifiedFIT) UncheckedSignatures() []string // image-level signature nodes: "present, not checked" (Q1)

// ReadImage returns the data after its hashes matched. A size above max is an
// error before any allocation; max must be positive.
func (v *VerifiedFIT) ReadImage(name string, max int64) ([]byte, error)

type FITKeyMatch struct {
	Key     string // FITTrustedKey.Name
	Hash    crypto.Hash
	Padding FITPadding
}

// VerifiedImage is one reference from the configuration to an image. An image
// named by two properties appears twice.
type VerifiedImage struct {
	Role  string // the property that names it: kernel, fdt, ramdisk, loadables…
	Index int    // its place in that property
	Name  string

	Type, OS, Arch, Compression string // "" when absent
	Load, Entry                 *uint64 // nil when absent
}

type FITSigner struct {
	Key     crypto.Signer
	Name    string // key-name-hint
	Hash    crypto.Hash // sha256 or stronger: a sha1 signer is refused (Q3)
	Padding FITPadding
	Rand    io.Reader // nil: see below
}

// New field of FITOptions: every configuration is signed by every signer.
//	Signers []FITSigner
```

**Configuration.** `Config` empty with `UseDefault` false is an error, and so
are both together. The unsigned `default` is followed only when the caller
asked for it in so many words, and `ConfigFromDefault` still reports it.

**What counts as signed by every key.** Entries of `Keys` with the same public
key (compared by value, not by `Name`) form **one** key. The key is satisfied
when one signature node of the configuration verifies under one of its entries.
By default every distinct key must be satisfied; with `AnyKey`, at least one.
To accept two hashes for one key, list the key twice: the choice stays visible,
and it does not turn one key into two. `Matches` names the entry that matched,
so an accepted sha1 stays visible downstream.

**Other signature nodes.** A signature node that matches no trusted key
(unknown key, algorithm we do not know, garbled value) is ignored. It is never
an error by itself: its content is not signed, so anyone could garble a second
signature to make a good one fail. It is never a success either: if the policy
is not met by the others, the result is `ErrFITUntrusted` or
`ErrFITBadSignature`.

**Only signed values.** Each field of `VerifiedImage` and each method above
reads a property of a listed node, from the walk of §3. The four data
properties, unlisted sub-nodes and the rest of the file have no accessor except
`NotVerified`, which gives names. `Load` and `Entry` exist only here and in the
unverified `FIT`: the documentation of the latter says so at each field.

**Refusals of the signer.** Signing a configuration that selects an OS-request
node is an error naming the node, and no file is written (Q2). A `FITSigner`
whose `Hash` is sha1 is an error (Q3). Verification of such a configuration
fails closed.

**Image signatures.** An image-level `signature*` node is never checked and
never exposed as verified (Q1). `UncheckedSignatures` lists their paths; the
CLI prints each as `image signature: present, not checked`. `NotVerified`
keeps naming the other unlisted sub-nodes, under a "not verified" heading.

**Random source.** `FITSigner.Rand` nil means: nil passed on to a
`*ecdsa.PrivateKey` (RFC 6979), `crypto/rand.Reader` passed to everything else
and always for PSS (§5.1). A nil reader never reaches a signer whose behaviour
we do not know.

Errors keep `ErrFITSignature` as the parent of `ErrFITUnsigned`,
`ErrFITUntrusted` (no trusted key matched), `ErrFITBadSignature`,
`ErrFITNoConfig` and `ErrFITImageKey`. `FIT` must keep the structure bytes it
parsed; today it keeps neither these nor the tree.

`Verify` and `AllowSignatures` do not change meaning: integrity only. Adding
the new function beside them breaks no caller.

### 6.3 CLI

| Command | Behaviour |
|---|---|
| `fwimg verify F` | as today: a signed FIT is refused, exit not 0 |
| `fwimg verify --allow-signatures F` | as today, plus a line `signature: NOT CHECKED` |
| `fwimg verify --fit-key NAME=FILE,ALGO[,pss] --fit-config C F` | verifies; prints the configuration, each key with the hash that matched, and the images with their roles |
| `… --fit-default-config` instead of `--fit-config C` | follows the file's `default` and prints that nobody signed that choice |
| `… --fit-any-key` | one of several keys is enough; without it all must have signed |
| `fwimg verify --fit-key-dtb FILE[,pss] --fit-config C F` | keys and required-mode from a control DTB |
| `… verify` on a FIT with image-level signature nodes | one line per node: `image signature: present, not checked (PATH)`; never in the list of verified keys (Q1) |
| `fwimg -O fit --fit-sign NAME=FILE,ALGO[,pss] …` | signs each configuration; a sha1 `ALGO` is a usage error (Q3); a configuration with OS-request nodes is refused, naming the node (Q2) |

Usage errors: `--fit-key…` with neither `--fit-config` nor
`--fit-default-config`, or with both; `--fit-key…` with `--allow-signatures`;
`--fit-key-dtb` with `--fit-any-key` or `--fit-key`, since the DTB holds the
policy. `--fit-key…` on anything but a FIT is an error: an unsigned format must never
read as verified. A sha1 key is accepted by `--fit-key` (the caller binds it,
Q3) and the output names the hash that matched.
New flags mean the prebuilt help (`cmd/fwimg/zz_hamadryad_prebuilt.go`) is
regenerated.

### 6.4 Bounds

| Resource | Bound | Reason |
|---|---|---|
| Input | `totalsize` at most the input length; structure and strings blocks inside it and disjoint | §3, §4 |
| Nesting | 32 in `ParseRaw` | the format's reference limit (boot/fdt_region.c:19); `fdt.MaxDepth` is 128 |
| Path of a listed node | 199 bytes; 4096 bytes for all paths, NULs included | the reference limits (fit-sig:480, 21) |
| Signed nodes | 100 | the reference limit (fit-sig:20) |
| Regions | 20 + 7 × nodes | the reference limit (fit-sig:516) |
| Hash sub-nodes per image | 8 (proposed) | one pass over the data feeds them all |
| Signature nodes per configuration | 16 (proposed) | with the next line, caps public-key operations |
| Trusted keys | 64 (proposed) | a pair is tried only if algorithm, padding and length match |
| Region digest | once per hash algorithm, so at most 4 | not once per pair of key and signature node, which would be 1024 |
| RSA modulus | 2048, 3072 or 4096 bits exactly | the algorithm names |
| Hashing images | each image once, streamed | `n` references to one image cost one pass |
| `ReadImage` | `max`, set by the caller, compared with the size before allocating; also the length of the file | `data-size` is unauthenticated |

All arithmetic on file values is in `uint64` with a check before conversion, so
that a 32-bit build refuses the same files.

---

## 7. Pull requests

| PR | Content | Accepted when |
|---|---|---|
| 1. fdt | `ParseRaw`, `Regions` | the worked example of ch7 (from line 214) gives its ranges; each refusal of §6.1 tested, duplicate properties and overlapping blocks included; on files both accept, `ParseRaw` and `Parse` give the same names and values; `FuzzParseRaw`: no panic, ranges ordered, disjoint, inside the structure block |
| 2. fwimg, verifier | sub-node kinds, node list, digest, RSA and ECDSA, policy, `VerifiedFIT` | digest recovery equals ours for mkimage signatures (§2.5) embedded and `-E`; every row of §4 refused with its named error, its positive control and, where the row has one, its witness; one table test of kinds shared by list and hash check; the zero `FITPolicy` refused; all/any over distinct keys, the same key twice, and a garbled second signature tested; `ReadImage` refuses above `max` without allocating, and refuses a file changed after verification; image-level signature nodes are listed by `UncheckedSignatures` and never by `Matches`; `FuzzFITVerifySignature`: with a fixed key and a corpus of signed files, whatever verifies has signed regions, referenced images **and every value `VerifiedFIT` returns** equal to the original's |
| 3. fwimg, CLI | `--fit-key`, output, README, docs, landing | exit codes tested for each row and each usage error of §6.3, including the `image signature: present, not checked` line; README no longer says signing is unsupported (README.md:90-92) |
| 4. fwimg, signer | `FITSigner`, `--fit-sign`, `fit_check_sign` in CI | `fit_check_sign` accepts every algorithm and refuses each negative control; same bytes twice for PKCS#1 v1.5 and ECDSA; a signer of another type, and PSS, are shown to receive a non-nil reader; missing key: error and no output file; a signer returning garbage is caught; **a configuration with an OS-request node: signing refused, naming the node, no output file, and verification of the same node fails closed (Q2); a sha1 `FITSigner` and a sha1 `--fit-sign` ALGO refused with no output file (Q3)** |
| 5. fwimg, control DTB | read keys and required-mode; writing them is a later, separate command (Q4) | over two keys × signed by none, one, both × mode absent, `all`, `any`: **never a yes where `fit_check_sign -k` says no** on the same DTB, and each no where it says yes is a documented stricter case; `required = "image"` alone (Q1) and mixed with `required = "conf"` keys (derived from Q1 and Q2): named error |

PR 2 carries the whole risk and wants an adversarial review by someone who did
not write it. Further fuzz targets: `FuzzFITNodeList` (2) and
`FuzzControlDTB` (5). Corpora hold public keys and signatures only; test
private keys are generated at run time, never committed.

---

## 8. Decisions of the maintainer

All four were decided on 2026-12-21.

| | Question | Decision |
|---|---|---|
| Q1 | Should image signatures be checked at all? | **No**: image-level (standalone) signatures are not checked. They are reported as "present, not checked" and never exposed as verified. Checking them invites reading the result as a guarantee. Two consequences: an image-level `signature*` node is an unlisted sub-node, so its name is reported and its content never exposed as verified (§6.2, §6.3); and a control DTB that holds only `required = "image"` keys gets an explicit error (§5.3). The same error for a DTB that mixes such keys with others is **derived** from Q1 and Q2, not stated by the maintainer. |
| Q2 | OS-request nodes: how are they verified and signed? | **Follow [fitspec] when verifying, failing closed, and the library refuses to sign** such a configuration. Cost: a FIT whose signed list lacks those nodes is rejected, with a message naming the node. Accepting it would trust properties that nobody signed. |
| Q3 | Accept sha1 signatures? | **Only if the caller binds sha1 to the key**, never by default. The library never writes one. The verified result names the hash that matched (`FITKeyMatch`), so the weaker choice stays visible. Weak image hashes (§4.1) stay refused with no switch. |
| Q4 | Should fwimg write public keys into a control DTB (`mkimage -K`)? | **Read first.** Writing comes later, as a separate command, once reading agrees with `fit_check_sign` on required-mode. Writing changes the bootloader's root of trust, a different responsibility from packing an image. |

**Design choices of this note**, not decisions of the maintainer, open to
objection: verify before sign; ECDSA deterministic by default; every key
required by default; the configuration named by the caller; `@` refused in
every node name, which rejects old FITs using `kernel@1`; `cipher-1` refused
although [fitspec] shows it.

---

## 9. Measurements

mkimage 2026.10 (Homebrew, macOS), `SOURCE_DATE_EPOCH=1700000000`, keys made for
the test and thrown away. A throwaway Go program selected regions by the rule
of §2 and verified with the Go standard library only. It is not in the
repository: PR 2 replaces it with tests.

- `sha256` with `rsa2048` PKCS#1 v1.5, `rsa2048` PSS, `ecdsa256`, `ecdsa384`,
  `secp521r1`, each embedded and with `-E`: **10 of 10 verified**.
- Signing the same input twice: equal bytes for PKCS#1 v1.5, different for PSS
  and for every ECDSA.
- `hashed-strings` is `0, 0x7a` while the final strings block is 177 bytes (199
  with `-E`): the block grows after signing, so its full length cannot be used.

**Not measured:** `fit_check_sign` (not installed here), sha1, sha384 and
sha512 signatures, rsa3072 and rsa4096, cipher and dm-verity nodes, control
DTBs with several keys or a required-mode, `-p`, `-B`, and every tampered file
of §4 with its witness. Those are work for PRs 2, 4 and 5, not results.
