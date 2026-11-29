//go:build floor_crypto

package main

// The four hashes a FIT image can ask for, and the SHA-256 of a manifest:
// crypto/md5 and crypto/sha1 pull crypto/internal/fips140only, so the whole
// FIPS 140 module (go-binfmt/fwimg#33).
import (
	_ "crypto/md5"
	_ "crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
)
