"""QCore ML-DSA-65 conformance vectors for BNB Smart Chain.

BSC is an EVM chain, so a post quantum account uses an Ethereum style address,
the low 20 bytes of Keccak-256 over the public key. ML-DSA-65 is the FIPS 204
parameter set at NIST level 3, a sensible match for an EVM precompile. Vectors are
produced with OpenSSL, independent of the Go library a BSC precompile would use,
so a passing cross check is real interop evidence.

Author Paul O'Neil, founder of Quantova.
"""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from Crypto.Hash import keccak

ALG = "ML-DSA-65"
PK_LEN = 1952
SIG_LEN = 3309
OUT = Path(__file__).resolve().parent.parent / "vectors"
OUT.mkdir(parents=True, exist_ok=True)

_HEADER = {}


def openssl(args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True).stdout


def spki_header():
    if "h" not in _HEADER:
        with tempfile.TemporaryDirectory() as d:
            sk = Path(d) / "k.pem"
            openssl(["genpkey", "-algorithm", ALG, "-out", str(sk)])
            der = openssl(["pkey", "-in", str(sk), "-pubout", "-outform", "DER"])
        _HEADER["h"] = der[:-PK_LEN]
    return _HEADER["h"]


def keygen():
    with tempfile.TemporaryDirectory() as d:
        sk = Path(d) / "sk.pem"
        openssl(["genpkey", "-algorithm", ALG, "-out", str(sk)])
        der = openssl(["pkey", "-in", str(sk), "-pubout", "-outform", "DER"])
        pk = der[-PK_LEN:]
        assert len(pk) == PK_LEN
        return sk.read_bytes(), pk


def sign(sk_bytes, msg):
    with tempfile.TemporaryDirectory() as d:
        sk = Path(d) / "sk.pem"; sk.write_bytes(sk_bytes)
        m = Path(d) / "m.bin"; m.write_bytes(msg)
        sig = openssl(["pkeyutl", "-sign", "-inkey", str(sk), "-rawin", "-in", str(m)])
        assert len(sig) == SIG_LEN, len(sig)
        return sig


def verify(pk, msg, sig):
    if len(pk) != PK_LEN or len(sig) != SIG_LEN:
        return False
    with tempfile.TemporaryDirectory() as d:
        pub = Path(d) / "pub.der"; pub.write_bytes(spki_header() + pk)
        m = Path(d) / "m.bin"; m.write_bytes(msg)
        s = Path(d) / "s.bin"; s.write_bytes(sig)
        r = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub),
                            "-keyform", "DER", "-rawin", "-in", str(m), "-sigfile", str(s)],
                           capture_output=True)
        return r.returncode == 0 and b"Successfully" in r.stdout


def evm_address(pk):
    h = keccak.new(digest_bits=256); h.update(pk)
    return "0x" + h.digest()[12:32].hex()


def main():
    cases, checks = [], {"pos": 0, "neg": 0, "fail": 0}
    signers = [keygen() for _ in range(3)]

    for i, (sk, pk) in enumerate(signers):
        msg = hashlib.sha256(f"bsc-mldsa-{i}".encode()).digest()
        sig = sign(sk, msg)
        ok = verify(pk, msg, sig)
        checks["pos" if ok else "fail"] += 1
        cases.append({"scenario": "verify", "public_key": pk.hex(), "message": msg.hex(),
                      "signature": sig.hex(), "address": evm_address(pk),
                      "pk_len": len(pk), "sig_len": len(sig), "expected": "valid"})

    sk0, pk0 = signers[0]
    bm = hashlib.sha256(b"neg").digest()
    bs = sign(sk0, bm)
    bad = bytearray(bs); bad[0] ^= 0x01
    negs = [
        ("flipped_signature", pk0, bm, bytes(bad)),
        ("tampered_message", pk0, hashlib.sha256(b"other").digest(), bs),
        ("wrong_public_key", signers[1][1], bm, bs),
        ("short_signature", pk0, bm, bs[:-1]),
        ("long_public_key", pk0 + b"\x00", bm, bs),
    ]
    for name, pk, m, s in negs:
        length_ok = len(pk) == PK_LEN and len(s) == SIG_LEN
        rejected = (not verify(pk, m, s)) if length_ok else True
        checks["neg" if rejected else "fail"] += 1
        cases.append({"scenario": "negative", "case": name, "public_key": pk.hex(),
                      "message": m.hex(), "signature": s.hex(),
                      "pk_len": len(pk), "sig_len": len(s), "expected": "reject"})

    corpus = {
        "name": "QCore ML-DSA-65 conformance vectors for BNB Smart Chain",
        "author": "Paul O'Neil, founder of Quantova",
        "standard": "NIST FIPS 204 ML-DSA-65",
        "address": "0x then the low 20 bytes of Keccak-256 over the public key",
        "producer": "OpenSSL " + openssl(["version"]).decode().split()[1],
        "pk_len": PK_LEN, "sig_len": SIG_LEN, "count": len(cases), "cases": cases,
    }
    (OUT / "mldsa65_vectors.json").write_text(json.dumps(corpus, indent=2))
    print("self check", checks, "cases", len(cases))
    if checks["fail"]:
        raise SystemExit("a vector did not behave as labelled")
    print("all vectors behave as labelled")


if __name__ == "__main__":
    main()
