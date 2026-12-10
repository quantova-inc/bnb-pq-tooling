// QCore hierarchical deterministic derivation of ML-DSA accounts for BNB Smart
// Chain.
//
// ML-DSA-65 key generation takes a 32 byte seed and is reproducible, so a wallet
// holds one mnemonic and derives every post quantum account from it. The path is
// walked with SLIP-0010 over the ed25519 node function, hardened at every level,
// because a lattice key has no public child derivation. The 32 byte node private
// key is the ML-DSA seed. The address is the Ethereum style low 20 bytes of
// Keccak-256 over the public key, since BSC is an EVM chain and uses coin type 60.
//
// Path, m / 44' / 60' / account' / change' / index'.
//
// Author Paul O'Neil, founder of Quantova.
package hd

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/sha3"
)

const (
	hardened    = uint32(0x80000000)
	bscCoinType = uint32(60)
)

// MnemonicToSeed is the BIP-39 seed, PBKDF2 HMAC SHA512, 2048 rounds.
func MnemonicToSeed(mnemonic, passphrase string) []byte {
	return pbkdf2.Key([]byte(mnemonic), []byte("mnemonic"+passphrase), 2048, 64, sha512.New)
}

func master(seed []byte) (key, chainCode []byte) {
	h := hmac.New(sha512.New, []byte("ed25519 seed"))
	h.Write(seed)
	i := h.Sum(nil)
	return i[:32], i[32:]
}

func child(key, chainCode []byte, index uint32) (nextKey, nextChain []byte) {
	// SLIP-0010 ed25519 is hardened only; data is 0x00 then the parent key then
	// the index as a big-endian uint32
	data := make([]byte, 1+32+4)
	copy(data[1:], key)
	binary.BigEndian.PutUint32(data[33:], index)
	h := hmac.New(sha512.New, chainCode)
	h.Write(data)
	i := h.Sum(nil)
	return i[:32], i[32:]
}

// DeriveSeed returns the 32 byte ML-DSA seed for a BSC account path.
func DeriveSeed(mnemonic string, account, change, index uint32, passphrase string) [32]byte {
	key, chainCode := master(MnemonicToSeed(mnemonic, passphrase))
	for _, level := range []uint32{44, bscCoinType, account, change, index} {
		key, chainCode = child(key, chainCode, level+hardened)
	}
	var seed [32]byte
	copy(seed[:], key)
	return seed
}

// DeriveAccount returns the seed, the ML-DSA-65 public key and the EVM address.
func DeriveAccount(mnemonic string, account, change, index uint32, passphrase string) (seed [32]byte, publicKey []byte, address string) {
	seed = DeriveSeed(mnemonic, account, change, index, passphrase)
	pub, _ := mldsa65.NewKeyFromSeed(&seed)
	publicKey, _ = pub.MarshalBinary()
	h := sha3.NewLegacyKeccak256()
	h.Write(publicKey)
	address = "0x" + hex.EncodeToString(h.Sum(nil)[12:32])
	return seed, publicKey, address
}
