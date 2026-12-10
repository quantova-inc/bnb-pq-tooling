"""QCore ML-DSA conformance vectors for BNB Smart Chain, the full family.

Covers ML-DSA-44, 65 and 87 with their Phase 0 registry identifiers. BSC is an
EVM chain, so a post quantum account uses an Ethereum style address, the low 20
bytes of Keccak-256 over the public key. Vectors are produced with OpenSSL,
independent of the Go library a BSC precompile would use, so a passing cross
check is real interop evidence.

Author Paul O'Neil, founder of Quantova.
"""
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from Crypto.Hash import keccak

# alg, algId, public key length, signature length
FAMILY = [
    ("ML-DSA-44", "0x0001", 1312, 2420),
    ("ML-DSA-65", "0x0002", 1952, 3309),
    ("ML-DSA-87", "0x0003", 2592, 4627),
    ("SLH-DSA-SHA2-128s", "0x0004", 32, 7856),
]
OUT = Path(__file__).resolve().parent.parent / "vectors"
OUT.mkdir(parents=True, exist_ok=True)
_HEADER = {}


def openssl(args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True).stdout


def spki_header(alg, pk_len):
    if alg not in _HEADER:
        with tempfile.TemporaryDirectory() as d:
            sk = Path(d) / "k.pem"
            openssl(["genpkey", "-algorithm", alg, "-out", str(sk)])
            der = openssl(["pkey", "-in", str(sk), "-pubout", "-outform", "DER"])
        _HEADER[alg] = der[:-pk_len]
    return _HEADER[alg]


def keygen(alg, pk_len):
    with tempfile.TemporaryDirectory() as d:
        sk = Path(d) / "sk.pem"
        openssl(["genpkey", "-algorithm", alg, "-out", str(sk)])
        der = openssl(["pkey", "-in", str(sk), "-pubout", "-outform", "DER"])
        pk = der[-pk_len:]
        assert len(pk) == pk_len
        return sk.read_bytes(), pk


def sign(sk_bytes, msg, sig_len):
    with tempfile.TemporaryDirectory() as d:
        sk = Path(d) / "sk.pem"; sk.write_bytes(sk_bytes)
        m = Path(d) / "m.bin"; m.write_bytes(msg)
        sig = openssl(["pkeyutl", "-sign", "-inkey", str(sk), "-rawin", "-in", str(m)])
        assert len(sig) == sig_len, len(sig)
        return sig


def verify(alg, pk_len, sig_len, pk, msg, sig):
    if len(pk) != pk_len or len(sig) != sig_len:
        return False
    with tempfile.TemporaryDirectory() as d:
        pub = Path(d) / "pub.der"; pub.write_bytes(spki_header(alg, pk_len) + pk)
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
    for alg, alg_id, pk_len, sig_len in FAMILY:
        signers = [keygen(alg, pk_len) for _ in range(2)]
        for i, (sk, pk) in enumerate(signers):
            msg = hashlib.sha256(f"{alg}-{i}".encode()).digest()
            sig = sign(sk, msg, sig_len)
            ok = verify(alg, pk_len, sig_len, pk, msg, sig)
            checks["pos" if ok else "fail"] += 1
            cases.append({"scheme": alg, "alg_id": alg_id, "scenario": "verify",
                          "public_key": pk.hex(), "message": msg.hex(), "signature": sig.hex(),
                          "address": evm_address(pk), "pk_len": len(pk), "sig_len": len(sig),
                          "expected": "valid"})

        sk0, pk0 = signers[0]
        bm = hashlib.sha256(f"{alg}-neg".encode()).digest()
        bs = sign(sk0, bm, sig_len)
        bad = bytearray(bs); bad[0] ^= 0x01
        negs = [
            ("flipped_signature", pk0, bm, bytes(bad)),
            ("tampered_message", pk0, hashlib.sha256(b"other").digest(), bs),
            ("wrong_public_key", signers[1][1], bm, bs),
            ("short_signature", pk0, bm, bs[:-1]),
        ]
        for name, pk, m, s in negs:
            length_ok = len(pk) == pk_len and len(s) == sig_len
            rejected = (not verify(alg, pk_len, sig_len, pk, m, s)) if length_ok else True
            checks["neg" if rejected else "fail"] += 1
            cases.append({"scheme": alg, "alg_id": alg_id, "scenario": "negative", "case": name,
                          "public_key": pk.hex(), "message": m.hex(), "signature": s.hex(),
                          "pk_len": len(pk), "sig_len": len(s), "expected": "reject"})

    corpus = {
        "name": "QCore post quantum signature conformance vectors for BNB Smart Chain",
        "author": "Paul O'Neil, founder of Quantova",
        "standard": "NIST FIPS 204 ML-DSA-44, 65, 87 and FIPS 205 SLH-DSA-SHA2-128s",
        "address": "0x then the low 20 bytes of Keccak-256 over the public key",
        "producer": "OpenSSL " + openssl(["version"]).decode().split()[1],
        "count": len(cases), "cases": cases,
    }
    (OUT / "mldsa_vectors.json").write_text(json.dumps(corpus, indent=2))
    print("self check", checks, "cases", len(cases))
    if checks["fail"]:
        raise SystemExit("a vector did not behave as labelled")
    print("all vectors behave as labelled")


if __name__ == "__main__":
    main()
