// A registry-dispatching post quantum verification precompile for BNB Smart Chain.
//
// BSC is a go-ethereum fork with no post quantum verification precompile. This
// implements the geth PrecompiledContract interface and verifies a signature by
// reading the 16 bit algorithm identifier from the Phase 0 registry in
// bnb-chain/BEPs PR 726 (BEP-713 roadmap) and dispatching on it, rather than
// inferring the scheme from a field width. The identifier scheme is the whole
// point of the Phase 0 registry, so the verifier that consumes it reads it first.
//
// Input is algId(2 big endian) then publicKey then message(32) then signature.
// It returns a 32 byte word, one for a valid signature, zero otherwise. The whole
// ML-DSA family and SLH-DSA-SHA2-128s are implemented with cloudflare/circl, and
// the table extends to the other registered identifiers.
//
// Author Paul O'Neil, founder of Quantova.
package conformance

import (
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/cloudflare/circl/sign/slhdsa"
)

const MessageLen = 32

type scheme struct {
	pkLen  int
	sigLen int
	gas    uint64
	verify func(pk, msg, sig []byte) bool
}

// registry maps a Phase 0 algId to the fixed rules for that scheme.
var registry = map[uint16]scheme{
	0x0001: {mldsa44.PublicKeySize, mldsa44.SignatureSize, 42000, func(pk, msg, sig []byte) bool {
		var p mldsa44.PublicKey
		if p.UnmarshalBinary(pk) != nil {
			return false
		}
		return mldsa44.Verify(&p, msg, nil, sig)
	}},
	0x0002: {mldsa65.PublicKeySize, mldsa65.SignatureSize, 60000, func(pk, msg, sig []byte) bool {
		var p mldsa65.PublicKey
		if p.UnmarshalBinary(pk) != nil {
			return false
		}
		return mldsa65.Verify(&p, msg, nil, sig)
	}},
	0x0003: {mldsa87.PublicKeySize, mldsa87.SignatureSize, 80000, func(pk, msg, sig []byte) bool {
		var p mldsa87.PublicKey
		if p.UnmarshalBinary(pk) != nil {
			return false
		}
		return mldsa87.Verify(&p, msg, nil, sig)
	}},
}

// SLH-DSA-SHA2-128s, FIPS 205, identifier 0x0004, is a conservative hash based
// alternative to ML-DSA. circl needs the scheme to rebuild a public key and wraps
// the message, so it is added through init rather than the literal above.
func init() {
	id, err := slhdsa.IDByName("SLH-DSA-SHA2-128s")
	if err != nil {
		return
	}
	sch := id.Scheme()
	registry[0x0004] = scheme{
		pkLen:  sch.PublicKeySize(),
		sigLen: sch.SignatureSize(),
		gas:    55000,
		verify: func(pk, msg, sig []byte) bool {
			p, err := sch.UnmarshalBinaryPublicKey(pk)
			if err != nil {
				return false
			}
			spk, ok := p.(slhdsa.PublicKey)
			if !ok {
				return false
			}
			return slhdsa.Verify(&spk, slhdsa.NewMessage(msg), sig, nil)
		},
	}
}

const unknownAlgGas = 3000

// PQVerify is the precompile. It is stateless and deterministic.
type PQVerify struct{}

func algID(input []byte) (uint16, bool) {
	if len(input) < 2 {
		return 0, false
	}
	return uint16(input[0])<<8 | uint16(input[1]), true
}

// RequiredGas is charged per scheme, since verification cost differs by scheme.
func (c *PQVerify) RequiredGas(input []byte) uint64 {
	id, ok := algID(input)
	if !ok {
		return unknownAlgGas
	}
	if s, found := registry[id]; found {
		return s.gas
	}
	return unknownAlgGas
}

// Run reads the identifier, dispatches, and returns the boolean word.
func (c *PQVerify) Run(input []byte) ([]byte, error) {
	out := make([]byte, 32)
	id, ok := algID(input)
	if !ok {
		return out, nil
	}
	s, found := registry[id]
	if !found {
		return out, nil
	}
	if len(input) != 2+s.pkLen+MessageLen+s.sigLen {
		return out, nil
	}
	pk := input[2 : 2+s.pkLen]
	msg := input[2+s.pkLen : 2+s.pkLen+MessageLen]
	sig := input[2+s.pkLen+MessageLen:]
	if s.verify(pk, msg, sig) {
		out[31] = 1
	}
	return out, nil
}
