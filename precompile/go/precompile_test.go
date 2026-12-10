// Runs the registry-dispatching precompile against the external corpus across the
// ML-DSA family. A valid vector returns one, every negative returns zero, an
// unregistered identifier returns zero, and the gas is charged per scheme.
//
// Author Paul O'Neil, founder of Quantova.
package conformance

import (
	"encoding/binary"
	"testing"
)

func envelope(algID uint16, pk, msg, sig []byte) []byte {
	out := make([]byte, 2+len(pk)+len(msg)+len(sig))
	binary.BigEndian.PutUint16(out[:2], algID)
	n := 2
	n += copy(out[n:], pk)
	n += copy(out[n:], msg)
	copy(out[n:], sig)
	return out
}

func TestPrecompileRegistryDispatch(t *testing.T) {
	c := loadCorpus(t)
	pc := &PQVerify{}
	positives, negatives := 0, 0

	for i, cs := range c.Cases {
		id := parseAlgID(cs.AlgID)
		input := envelope(id, mustHex(cs.PublicKey), mustHex(cs.Message), mustHex(cs.Signature))
		out, err := pc.Run(input)
		if err != nil {
			t.Fatalf("case %d returned an error: %v", i, err)
		}
		want := byte(0)
		if cs.Expected == "valid" {
			want = 1
		}
		if len(out) != 32 || out[31] != want {
			t.Fatalf("case %d (%s %s%s): want word %d got %d", i, cs.Scheme, cs.Scenario, cs.Case, want, out[31])
		}
		if cs.Expected == "valid" {
			if g := pc.RequiredGas(input); g != registry[id].gas {
				t.Fatalf("case %d gas %d != %d", i, g, registry[id].gas)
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
	input := envelope(0x0099, mustHex(valid.PublicKey), mustHex(valid.Message), mustHex(valid.Signature))
	out, _ := pc.Run(input)
	if out[31] != 0 {
		t.Fatal("unregistered identifier must be rejected")
	}
	if pc.RequiredGas(input) != unknownAlgGas {
		t.Fatal("unregistered identifier must be charged the floor gas")
	}

	t.Logf("precompile: %d positives returned one across the signature registry, %d negatives and an unknown id returned zero", positives, negatives)
}
