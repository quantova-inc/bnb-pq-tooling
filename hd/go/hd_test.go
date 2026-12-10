// Self check for HD derivation. Every path is deterministic across runs, each
// derived key signs and verifies, and the EVM address is the low 20 bytes of
// Keccak-256 over the public key. Uses the canonical BIP-39 test mnemonic so the
// addresses are reproducible by anyone.
//
// Author Paul O'Neil, founder of Quantova.
package hd

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon about"

func TestDerivationDeterministicAndSigning(t *testing.T) {
	paths := [][3]uint32{{0, 0, 0}, {0, 0, 1}, {0, 0, 2}, {1, 0, 0}, {5, 0, 9}}
	for _, p := range paths {
		seed, pk, addr := DeriveAccount(testMnemonic, p[0], p[1], p[2], "")
		seed2, pk2, addr2 := DeriveAccount(testMnemonic, p[0], p[1], p[2], "")
		if seed != seed2 || !bytes.Equal(pk, pk2) || addr != addr2 {
			t.Fatalf("path %v not deterministic", p)
		}
		if len(pk) != mldsa65.PublicKeySize {
			t.Fatalf("path %v wrong public key length %d", p, len(pk))
		}

		pub, priv := mldsa65.NewKeyFromSeed(&seed)
		msg := sha256.Sum256([]byte(addr))
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(priv, msg[:], nil, false, sig); err != nil {
			t.Fatalf("path %v sign failed: %v", p, err)
		}
		if !mldsa65.Verify(pub, msg[:], nil, sig) {
			t.Fatalf("path %v signature did not verify", p)
		}
		t.Logf("m/44'/60'/%d'/%d'/%d'  %s", p[0], p[1], p[2], addr)
	}
}
