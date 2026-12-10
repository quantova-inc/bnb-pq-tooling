```
BEP: <to be assigned>
Title: Post Quantum Signature Verification Precompile
Description: A BSC precompile that verifies a post quantum signature by dispatching on the Phase 0 algorithm registry, so contracts and account abstraction can check post quantum signatures on chain.
Status: Draft
Type: Standards
Created: 2026-12-10
Author: Paul O'Neil, founder of Quantova
```

# BEP-draft: Post Quantum Signature Verification Precompile

## 1. Abstract

This BEP adds one precompiled contract to BNB Smart Chain that verifies a post
quantum signature. The precompile reads the 16 bit algorithm identifier defined
by the Phase 0 registry, looks up the fixed rules for that scheme, and returns a
boolean word. It gives contracts and account abstraction a way to check a post
quantum signature on chain without a fork for each new scheme, because the scheme
is declared in the input rather than inferred from a field width.

## 2. Motivation

The Phase 0 registry gives BNB Chain a single way to name a post quantum scheme.
Nothing on chain can yet act on that name. Account abstraction, smart contract
wallets and bridges that want to accept a post quantum signature today have to
verify it in EVM bytecode, which for a lattice scheme is far past the block gas
limit. A precompile is the only practical way to verify an ML-DSA signature on
BSC. Verifying in native code at a fixed price is exactly what the ECDSA recover
and the BLS verify precompiles already do for their schemes.

## 3. Specification

### 3.1 Address and interface

The precompile is registered at a reserved address in the BSC precompile range.
It implements the standard interface, a fixed gas price per scheme and a verify
function.

### 3.2 Input

The input is the concatenation

```
algId (2 bytes, big endian) || publicKey || message (32 bytes) || signature
```

`algId` is an identifier from the Phase 0 registry. `publicKey` and `signature`
are the fixed lengths that registry fixes for the scheme. `message` is the 32
byte digest being verified.

For ML-DSA-65, algId `0x0002`, the public key is 1952 bytes and the signature is
3309 bytes, so the input is 5295 bytes.

### 3.3 Behaviour

The precompile reads `algId`. If the identifier is not registered or not
implemented, or the input length is not the exact length that identifier fixes,
it returns a 32 byte word of zero. Otherwise it verifies the signature over the
message under the public key, with an empty context, and returns a 32 byte word
whose last byte is one for a valid signature and zero otherwise. The precompile
is stateless and deterministic.

### 3.4 Gas

The gas is fixed per scheme, since verification cost does not vary with the input
for a given scheme. An unregistered identifier is charged a small floor.

## 4. Rationale

Dispatching on the declared identifier is the principle of the Phase 0 registry,
so the verifier that consumes the registry reads the identifier first. A flat
input, rather than the nested envelope the registry defines for storage and
transport, keeps the precompile cheap to parse and bounds the work before any
cryptography runs. ML-DSA is the finalised NIST signature standard, so it is the
first scheme the switch implements, and the other registered identifiers are
added the same way.

## 5. Backwards Compatibility

Additive. The precompile occupies a new address and changes no existing
behaviour. A contract that does not call it is unaffected.

## 6. Reference Implementation

A Go reference implementing the go-ethereum precompile interface with
cloudflare/circl, and a conformance suite that verifies external OpenSSL produced
vectors through the precompile and confirms the same EVM address, are in the
Quantova bnb-pq-tooling repository under `precompile`.

## 7. License

The content is licensed under CC0.
