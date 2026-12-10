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
// It returns a 32 byte word, one for a valid signature, zero otherwise. ML-DSA-65
// (algId 0x0002) is implemented with cloudflare/circl; the switch extends to the
// other registered identifiers.
//
// Author Paul O'Neil, founder of Quantova.
package conformance

import "github.com/cloudflare/circl/sign/mldsa/mldsa65"

const (
	AlgMLDSA65 uint16 = 0x0002 // ML-DSA-65, FIPS 204, per the Phase 0 registry

	MessageLen          = 32
	MLDSA65PublicKeyLen = mldsa65.PublicKeySize // 1952
	MLDSA65SignatureLen = mldsa65.SignatureSize // 3309
	MLDSA65VerifyGas    = 60000
	unknownAlgGas       = 3000
)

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
	switch id {
	case AlgMLDSA65:
		return MLDSA65VerifyGas
	default:
		return unknownAlgGas
	}
}

// Run reads the identifier, dispatches, and returns the boolean word.
func (c *PQVerify) Run(input []byte) ([]byte, error) {
	out := make([]byte, 32)
	id, ok := algID(input)
	if !ok {
		return out, nil
	}
	switch id {
	case AlgMLDSA65:
		want := 2 + MLDSA65PublicKeyLen + MessageLen + MLDSA65SignatureLen
		if len(input) != want {
			return out, nil
		}
		pk := input[2 : 2+MLDSA65PublicKeyLen]
		msg := input[2+MLDSA65PublicKeyLen : 2+MLDSA65PublicKeyLen+MessageLen]
		sig := input[2+MLDSA65PublicKeyLen+MessageLen:]

		var pub mldsa65.PublicKey
		if err := pub.UnmarshalBinary(pk); err != nil {
			return out, nil
		}
		if mldsa65.Verify(&pub, msg, nil, sig) {
			out[31] = 1
		}
		return out, nil
	default:
		// an unregistered or not yet implemented identifier is rejected
		return out, nil
	}
}
