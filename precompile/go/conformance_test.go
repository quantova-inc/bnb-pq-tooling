// Cross-implementation conformance for ML-DSA-65 on BNB Smart Chain.
//
// The vectors in ../vectors/mldsa65_vectors.json were produced by OpenSSL. This
// confirms cloudflare/circl, the Go library a BSC precompile would use, verifies
// every one and derives the same EVM address, so the signatures wallets and tools
// build elsewhere are the signatures a BSC precompile would accept.
//
// Author Paul O'Neil, founder of Quantova.
package conformance

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/sha3"
)

type vectorCase struct {
	Scenario  string `json:"scenario"`
	Case      string `json:"case"`
	PublicKey string `json:"public_key"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
	Address   string `json:"address"`
	Expected  string `json:"expected"`
}

type corpus struct {
	Cases []vectorCase `json:"cases"`
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestExternalVectorsVerifyUnderCircl(t *testing.T) {
	data, err := os.ReadFile("../vectors/mldsa65_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}

	positives, negatives := 0, 0
	for i, cs := range c.Cases {
		pk := mustHex(cs.PublicKey)
		msg := mustHex(cs.Message)
		sig := mustHex(cs.Signature)
		want := cs.Expected == "valid"

		// an out-of-bounds public key or signature is refused, treated as a reject
		verified := false
		if len(pk) == mldsa65.PublicKeySize && len(sig) == mldsa65.SignatureSize {
			var pub mldsa65.PublicKey
			if err := pub.UnmarshalBinary(pk); err == nil {
				verified = mldsa65.Verify(&pub, msg, nil, sig)
			}
		}
		if verified != want {
			t.Fatalf("case %d (%s%s): want %v got %v", i, cs.Scenario, cs.Case, want, verified)
		}

		if want {
			h := sha3.NewLegacyKeccak256()
			h.Write(pk)
			addr := "0x" + hex.EncodeToString(h.Sum(nil)[12:32])
			if addr != cs.Address {
				t.Fatalf("case %d address mismatch: %s != %s", i, addr, cs.Address)
			}
			positives++
		} else {
			negatives++
		}
	}

	if positives == 0 || negatives == 0 {
		t.Fatalf("expected positives and negatives, got %d and %d", positives, negatives)
	}
	t.Logf("circl verified %d positives, rejected %d negatives, addresses match", positives, negatives)
}
