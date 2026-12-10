// A Go reference for the Phase 0 versioned envelope of BNB Chain post quantum
// objects, matching the TypeScript reference in this repository. The envelope is a
// four byte header, version then the 16 bit algId big endian then the 8 bit object
// kind, followed by the body. A decoder reads the identifier and the kind and
// checks the body length against the fixed registry rule, so the scheme is read
// from the declared identifier, never inferred from the field width. See
// bnb-chain/BEPs PR 726.
//
// Author Paul O'Neil, founder of Quantova.
package registry

import (
	"errors"
	"fmt"
)

const EnvelopeVersion = 0x01

const (
	KindPublicKey  = 0x01
	KindSignature  = 0x02
	KindCommitment = 0x03
	KindCiphertext = 0x04
	KindSeed       = 0x05
)

type lenRule struct {
	fixed   int
	min     int
	max     int
	isRange bool
}

func (r lenRule) ok(n int) bool {
	if r.isRange {
		return n >= r.min && n <= r.max
	}
	return n == r.fixed
}

type entry struct {
	name    string
	class   string
	lengths map[string]lenRule
}

func fixed(n int) lenRule { return lenRule{fixed: n} }

var registry = map[uint16]entry{
	0x0001: {"ML-DSA-44", "signature", map[string]lenRule{"publicKey": fixed(1312), "signature": fixed(2420), "seed": fixed(32)}},
	0x0002: {"ML-DSA-65", "signature", map[string]lenRule{"publicKey": fixed(1952), "signature": fixed(3309), "seed": fixed(32)}},
	0x0003: {"ML-DSA-87", "signature", map[string]lenRule{"publicKey": fixed(2592), "signature": fixed(4627), "seed": fixed(32)}},
	0x0004: {"SLH-DSA-SHA2-128s", "signature", map[string]lenRule{"publicKey": fixed(32), "signature": fixed(7856)}},
	0x0005: {"FN-DSA-512", "signature", map[string]lenRule{"publicKey": fixed(896), "signature": {min: 617, max: 666, isRange: true}}},
	0x0101: {"ML-KEM-768", "kem", map[string]lenRule{"publicKey": fixed(1184), "ciphertext": fixed(1088)}},
	0x0201: {"SHA3-256", "commitment", map[string]lenRule{"commitment": fixed(32)}},
	0x0202: {"KECCAK-256", "commitment", map[string]lenRule{"commitment": fixed(32)}},
}

var kindClasses = map[byte][]string{
	KindPublicKey:  {"signature", "kem"},
	KindSignature:  {"signature"},
	KindCommitment: {"commitment"},
	KindCiphertext: {"kem"},
	KindSeed:       {"signature"},
}

var kindField = map[byte]string{
	KindPublicKey:  "publicKey",
	KindSignature:  "signature",
	KindCommitment: "commitment",
	KindCiphertext: "ciphertext",
	KindSeed:       "seed",
}

func rule(algID uint16, kind byte) (lenRule, entry, error) {
	e, found := registry[algID]
	if !found || algID == 0x0000 {
		return lenRule{}, entry{}, errors.New("unknown algorithm identifier")
	}
	classes, ok := kindClasses[kind]
	if !ok {
		return lenRule{}, entry{}, errors.New("unknown object kind")
	}
	allowed := false
	for _, c := range classes {
		if c == e.class {
			allowed = true
			break
		}
	}
	if !allowed {
		return lenRule{}, entry{}, errors.New("object kind not valid for this scheme")
	}
	r, present := e.lengths[kindField[kind]]
	if !present {
		return lenRule{}, entry{}, errors.New("object kind not supported by this scheme")
	}
	return r, e, nil
}

// Encode builds a versioned envelope, rejecting a body that does not match the
// registry rule for the identifier and kind.
func Encode(algID uint16, kind byte, body []byte) ([]byte, error) {
	r, _, err := rule(algID, kind)
	if err != nil {
		return nil, err
	}
	if !r.ok(len(body)) {
		return nil, fmt.Errorf("body length %d does not match the registry rule", len(body))
	}
	out := make([]byte, 4+len(body))
	out[0] = EnvelopeVersion
	out[1] = byte(algID >> 8)
	out[2] = byte(algID)
	out[3] = kind
	copy(out[4:], body)
	return out, nil
}

// Decoded is the result of reading an envelope.
type Decoded struct {
	AlgID uint16
	Kind  byte
	Name  string
	Body  []byte
}

// Decode reads a versioned envelope and checks it against the registry rule.
func Decode(env []byte) (Decoded, error) {
	if len(env) < 4 {
		return Decoded{}, errors.New("envelope shorter than the four byte header")
	}
	if env[0] != EnvelopeVersion {
		return Decoded{}, errors.New("unsupported envelope version")
	}
	algID := uint16(env[1])<<8 | uint16(env[2])
	kind := env[3]
	body := env[4:]
	r, e, err := rule(algID, kind)
	if err != nil {
		return Decoded{}, err
	}
	if !r.ok(len(body)) {
		return Decoded{}, fmt.Errorf("body length %d does not match the registry rule", len(body))
	}
	return Decoded{AlgID: algID, Kind: kind, Name: e.name, Body: body}, nil
}
