// QCore hybrid sealed message for BNB Smart Chain.
//
// Encrypts a message to a recipient under two key exchanges at once, the classical
// X25519 and the post quantum ML-KEM-768 at registry identifier 0x0101, combined
// with HKDF into one key for AES-256-GCM. The message stays confidential unless
// both exchanges are broken, so recorded traffic is not exposed the day X25519
// falls. The transcript is bound as the GCM associated data, so neither the
// ephemeral key nor the ciphertext can be swapped.
//
// Author Paul O'Neil, founder of Quantova.
package qkem

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"io"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const label = "QCore BSC hybrid sealed message v1"

// Sealed is the wire output of Seal.
type Sealed struct {
	EphemeralX [32]byte
	Ciphertext []byte // the ML-KEM ciphertext
	Nonce      []byte
	Box        []byte // the AES-256-GCM box
}

// Recipient holds the long term X25519 and ML-KEM-768 material.
type Recipient struct {
	xPriv  [32]byte
	XPub   [32]byte
	MLPub  kem.PublicKey
	mlPriv kem.PrivateKey
}

// NewRecipient draws a fresh recipient key pair for each exchange.
func NewRecipient() (*Recipient, error) {
	r := &Recipient{}
	if _, err := io.ReadFull(rand.Reader, r.xPriv[:]); err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(r.xPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(r.XPub[:], pub)
	pk, sk, err := mlkem768.Scheme().GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	r.MLPub, r.mlPriv = pk, sk
	return r, nil
}

func combine(ssX, ssPQ, transcript []byte) ([]byte, error) {
	ikm := append(append([]byte{}, ssX...), ssPQ...)
	info := append([]byte(label), transcript...)
	h := hkdf.New(sha256.New, ikm, nil, info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(h, key); err != nil {
		return nil, err
	}
	return key, nil
}

func transcriptOf(recipientXPub [32]byte, ephX [32]byte, mlPub kem.PublicKey, ct []byte) ([]byte, error) {
	mlBytes, err := mlPub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	t := make([]byte, 0, 32+32+len(mlBytes)+len(ct))
	t = append(t, recipientXPub[:]...)
	t = append(t, ephX[:]...)
	t = append(t, mlBytes...)
	t = append(t, ct...)
	return t, nil
}

// Seal encrypts plaintext to the recipient's public material.
func Seal(recipientXPub [32]byte, recipientMLPub kem.PublicKey, plaintext []byte) (Sealed, error) {
	var eph [32]byte
	if _, err := io.ReadFull(rand.Reader, eph[:]); err != nil {
		return Sealed{}, err
	}
	ephPubSlice, err := curve25519.X25519(eph[:], curve25519.Basepoint)
	if err != nil {
		return Sealed{}, err
	}
	var ephPub [32]byte
	copy(ephPub[:], ephPubSlice)

	ssX, err := curve25519.X25519(eph[:], recipientXPub[:])
	if err != nil {
		return Sealed{}, err
	}
	ct, ssPQ, err := mlkem768.Scheme().Encapsulate(recipientMLPub)
	if err != nil {
		return Sealed{}, err
	}
	transcript, err := transcriptOf(recipientXPub, ephPub, recipientMLPub, ct)
	if err != nil {
		return Sealed{}, err
	}
	key, err := combine(ssX, ssPQ, transcript)
	if err != nil {
		return Sealed{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return Sealed{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Sealed{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Sealed{}, err
	}
	box := gcm.Seal(nil, nonce, plaintext, transcript)
	return Sealed{EphemeralX: ephPub, Ciphertext: ct, Nonce: nonce, Box: box}, nil
}

// Open recovers the plaintext. A wrong recipient, a tampered ciphertext, a
// tampered ephemeral key or a tampered box all fail here.
func (r *Recipient) Open(s Sealed) ([]byte, error) {
	ssX, err := curve25519.X25519(r.xPriv[:], s.EphemeralX[:])
	if err != nil {
		return nil, err
	}
	ssPQ, err := mlkem768.Scheme().Decapsulate(r.mlPriv, s.Ciphertext)
	if err != nil {
		return nil, err
	}
	transcript, err := transcriptOf(r.XPub, s.EphemeralX, r.MLPub, s.Ciphertext)
	if err != nil {
		return nil, err
	}
	key, err := combine(ssX, ssPQ, transcript)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, s.Nonce, s.Box, transcript)
}
