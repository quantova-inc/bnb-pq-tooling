// Cross-implementation conformance for the ML-DSA family on BNB Smart Chain.
//
// The vectors in ../vectors/mldsa_vectors.json were produced by OpenSSL. This
// confirms cloudflare/circl, the Go library a BSC precompile would use, verifies
// every one through the same registry the precompile uses and derives the same EVM
// address, so the signatures wallets and tools build elsewhere are the signatures
// a BSC precompile would accept.
//
// Author Paul O'Neil, founder of Quantova.
package conformance

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"golang.org/x/crypto/sha3"
)

type vectorCase struct {
	Scheme    string `json:"scheme"`
	AlgID     string `json:"alg_id"`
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

func parseAlgID(s string) uint16 {
	v, err := strconv.ParseUint(s[2:], 16, 16)
	if err != nil {
		panic(err)
	}
	return uint16(v)
}

func loadCorpus(t *testing.T) corpus {
	data, err := os.ReadFile("../vectors/mldsa_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestExternalVectorsVerifyUnderCircl(t *testing.T) {
	c := loadCorpus(t)
	positives, negatives := 0, 0
	for i, cs := range c.Cases {
		id := parseAlgID(cs.AlgID)
		pk := mustHex(cs.PublicKey)
		msg := mustHex(cs.Message)
		sig := mustHex(cs.Signature)
		want := cs.Expected == "valid"

		verified := false
		if s, found := registry[id]; found && len(pk) == s.pkLen && len(sig) == s.sigLen {
			verified = s.verify(pk, msg, sig)
		}
		if verified != want {
			t.Fatalf("case %d (%s %s%s): want %v got %v", i, cs.Scheme, cs.Scenario, cs.Case, want, verified)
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
	t.Logf("circl verified %d positives across the signature registry, rejected %d negatives, addresses match", positives, negatives)
}
