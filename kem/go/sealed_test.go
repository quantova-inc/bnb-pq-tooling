// Self check for the hybrid sealed message. A round trip recovers the plaintext,
// and a tampered box, a tampered ciphertext, a tampered ephemeral key and a wrong
// recipient all fail. The ciphertext case shows the key genuinely depends on the
// ML-KEM exchange, not the classical one alone.
//
// Author Paul O'Neil, founder of Quantova.
package qkem

import (
	"bytes"
	"testing"
)

func TestHybridSealedMessage(t *testing.T) {
	r, err := NewRecipient()
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("post quantum sealed message on BNB Smart Chain")

	s, err := Seal(r.XPub, r.MLPub, plaintext)
	if err != nil {
		t.Fatal(err)
	}

	got, err := r.Open(s)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("round trip failed: err %v", err)
	}

	tamperedBox := s
	tamperedBox.Box = append([]byte{}, s.Box...)
	tamperedBox.Box[0] ^= 0x01
	if _, err := r.Open(tamperedBox); err == nil {
		t.Fatal("a tampered box must fail")
	}

	tamperedCT := s
	tamperedCT.Ciphertext = append([]byte{}, s.Ciphertext...)
	tamperedCT.Ciphertext[0] ^= 0x01
	if _, err := r.Open(tamperedCT); err == nil {
		t.Fatal("a tampered ML-KEM ciphertext must fail")
	}

	tamperedEph := s
	tamperedEph.EphemeralX[0] ^= 0x01
	if _, err := r.Open(tamperedEph); err == nil {
		t.Fatal("a tampered ephemeral key must fail")
	}

	other, err := NewRecipient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(s); err == nil {
		t.Fatal("a different recipient must not open the message")
	}

	t.Log("hybrid sealed message clean: round trip recovers, every tamper and a wrong recipient fail")
}
