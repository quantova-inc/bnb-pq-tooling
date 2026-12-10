// Runs the registry-dispatching precompile against the external corpus. A valid
// vector under algId 0x0002 returns one, every negative returns zero, an
// unregistered identifier returns zero, and the gas is charged per scheme.
//
// Author Paul O'Neil, founder of Quantova.
package conformance

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"testing"
)

func mldsa65Envelope(pk, msg, sig []byte) []byte {
	out := make([]byte, 2+len(pk)+len(msg)+len(sig))
	binary.BigEndian.PutUint16(out[:2], AlgMLDSA65)
	n := 2
	n += copy(out[n:], pk)
	n += copy(out[n:], msg)
	copy(out[n:], sig)
	return out
}

func loadCorpus(t *testing.T) corpus {
	data, err := os.ReadFile("../vectors/mldsa65_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPrecompileRegistryDispatch(t *testing.T) {
	c := loadCorpus(t)
	pc := &PQVerify{}
	positives, negatives := 0, 0

	for i, cs := range c.Cases {
		input := mldsa65Envelope(mustHex(cs.PublicKey), mustHex(cs.Message), mustHex(cs.Signature))
		out, err := pc.Run(input)
		if err != nil {
			t.Fatalf("case %d returned an error: %v", i, err)
		}
		want := byte(0)
		if cs.Expected == "valid" {
			want = 1
		}
		if out[31] != want || len(out) != 32 {
			t.Fatalf("case %d (%s%s): want word %d got %d", i, cs.Scenario, cs.Case, want, out[31])
		}
		if cs.Expected == "valid" {
			if g := pc.RequiredGas(input); g != MLDSA65VerifyGas {
				t.Fatalf("case %d gas %d != %d", i, g, MLDSA65VerifyGas)
			}
			positives++
		} else {
			negatives++
		}
	}
	if positives == 0 || negatives == 0 {
		t.Fatalf("expected positives and negatives, got %d and %d", positives, negatives)
	}

	// an unregistered identifier is rejected and charged the floor
	valid := c.Cases[0]
	input := mldsa65Envelope(mustHex(valid.PublicKey), mustHex(valid.Message), mustHex(valid.Signature))
	input[0], input[1] = 0x00, 0x99 // not in the registry
	out, _ := pc.Run(input)
	if out[31] != 0 {
		t.Fatal("unregistered identifier must be rejected")
	}
	if pc.RequiredGas(input) != unknownAlgGas {
		t.Fatal("unregistered identifier must be charged the floor gas")
	}

	t.Logf("precompile: %d positives returned one, %d negatives and an unknown id returned zero", positives, negatives)
}
