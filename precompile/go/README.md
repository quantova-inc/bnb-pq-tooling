# QCore post quantum verification precompile for BNB Smart Chain

A reference precompile that verifies a post quantum signature on BSC by reading
the 16 bit algorithm identifier from the Phase 0 registry (BEP-713 roadmap, the
registry in [bnb-chain/BEPs PR 726](https://github.com/bnb-chain/BEPs/pull/726))
and dispatching on it. It is the on chain verification layer the registry is built
to carry, so it reads the declared identifier rather than inferring the scheme
from a field width.

Author Paul O'Neil, founder of Quantova.

## What it is

- `precompile.go` implements the go-ethereum `PrecompiledContract` interface
  (`RequiredGas` and `Run`) so it can drop into `core/vm`. Input is
  `algId(2 big endian) || publicKey || message(32) || signature`. It returns a 32
  byte word, one for a valid signature, zero otherwise.
- The ML-DSA family at `0x0001`, `0x0002`, `0x0003` under FIPS 204, and
  SLH-DSA-SHA2-128s at `0x0004` under FIPS 205, are implemented with
  [cloudflare/circl](https://github.com/cloudflare/circl). The table extends to the
  other registered identifiers.
- `conformance_test.go` confirms circl verifies the external OpenSSL vectors and
  derives the same EVM address. `precompile_test.go` runs the external vectors
  through the precompile, a valid one returns one, every negative and an
  unregistered identifier return zero, and the gas is charged per scheme.
- `vectors/mldsa_vectors.json` is produced by OpenSSL, independent of circl, so
  a pass is real cross implementation interop. `python/gen_vectors.py` regenerates
  and self checks it.

## Run it

```
cd go
go test -v
```

Needs OpenSSL 3.5 or later to regenerate the vectors, and `pycryptodome` for the
Keccak address.

## Standard

NIST FIPS 204 ML-DSA. The algorithm registry is Phase 0 of the BNB Chain post
quantum roadmap, BEP-713.
