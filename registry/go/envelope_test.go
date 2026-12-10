// Confirms the Go envelope reference matches the TypeScript one byte for byte.
// Every valid vector decodes and re-encodes to the exact same bytes, and every
// reject vector is rejected. The vectors are produced by the TypeScript
// generator, so this is cross language parity, not one side agreeing with itself.
//
// Author Paul O'Neil, founder of Quantova.
package registry

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type vectors struct {
	Valid []struct {
		Scheme   string `json:"scheme"`
		Kind     string `json:"kind"`
		Envelope string `json:"envelope"`
	} `json:"valid"`
	Reject []struct {
		Reason   string `json:"reason"`
		Envelope string `json:"envelope"`
	} `json:"reject"`
}

func TestEnvelopeParityWithTypeScript(t *testing.T) {
	data, err := os.ReadFile("../vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}

	for i, c := range v.Valid {
		env, err := hex.DecodeString(c.Envelope)
		if err != nil {
			t.Fatalf("valid %d bad hex: %v", i, err)
		}
		d, err := Decode(env)
		if err != nil {
			t.Fatalf("valid %d (%s %s) did not decode: %v", i, c.Scheme, c.Kind, err)
		}
		if d.Name != c.Scheme {
			t.Fatalf("valid %d name %s != %s", i, d.Name, c.Scheme)
		}
		reencoded, err := Encode(d.AlgID, d.Kind, d.Body)
		if err != nil {
			t.Fatalf("valid %d did not re-encode: %v", i, err)
		}
		if hex.EncodeToString(reencoded) != c.Envelope {
			t.Fatalf("valid %d re-encode mismatch", i)
		}
	}

	for i, c := range v.Reject {
		env, err := hex.DecodeString(c.Envelope)
		if err != nil {
			t.Fatalf("reject %d bad hex: %v", i, err)
		}
		if _, err := Decode(env); err == nil {
			t.Fatalf("reject %d (%s) decoded when it should fail", i, c.Reason)
		}
	}

	t.Logf("parity holds: %d valid envelopes round trip, %d reject envelopes rejected", len(v.Valid), len(v.Reject))
}
