"""NIST ACVP known-answer tests for the installed ML-KEM and ML-DSA backend.

Run from the repo root:

    python3 audit/kat.py

Downloads the NIST vectors on first run into `audit/vectors/` (gitignored).
This checks correctness only. It is not a side-channel or code audit.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

BASE = (
    "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/"
    "gen-val/json-files"
)
VECTORS = Path(__file__).resolve().parent / "vectors"
FILES = {
    "mlkem_keygen": "ML-KEM-keyGen-FIPS203/internalProjection.json",
    "mlkem_decap": "ML-KEM-encapDecap-FIPS203/internalProjection.json",
    "mldsa_sigver": "ML-DSA-sigVer-FIPS204/internalProjection.json",
    "mldsa_siggen": "ML-DSA-sigGen-FIPS204/internalProjection.json",
}


def load(key: str) -> dict:
    path = VECTORS / key
    if not path.exists():
        VECTORS.mkdir(parents=True, exist_ok=True)
        url = f"{BASE}/{FILES[key]}"
        print(f"downloading {url}")
        with urllib.request.urlopen(url, timeout=120) as response:
            path.write_bytes(response.read())
    return json.loads(path.read_text(encoding="utf-8"))


def mlkem_keygen() -> tuple[int, int]:
    data = load("mlkem_keygen")
    passed = failed = 0
    for group in data["testGroups"]:
        if group["parameterSet"] != "ML-KEM-768":
            continue
        for test in group["tests"]:
            seed = bytes.fromhex(test["d"]) + bytes.fromhex(test["z"])
            key = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
            ok = key.public_key().public_bytes_raw() == bytes.fromhex(test["ek"])
            ok = ok and key.private_bytes_raw() == seed
            passed += ok
            failed += not ok
    return passed, failed


def mldsa_sigver() -> tuple[int, int]:
    data = load("mldsa_sigver")
    passed = failed = 0
    for group in data["testGroups"]:
        if (
            group["parameterSet"] != "ML-DSA-65"
            or group["preHash"] != "pure"
            or group["externalMu"]
            or group["signatureInterface"] != "external"
        ):
            continue
        for test in group["tests"]:
            public_key = mldsa.MLDSA65PublicKey.from_public_bytes(
                bytes.fromhex(test["pk"])
            )
            try:
                public_key.verify(
                    bytes.fromhex(test["signature"]),
                    bytes.fromhex(test["message"]),
                    bytes.fromhex(test["context"]),
                )
                accepted = True
            except Exception:
                accepted = False
            ok = accepted == test["testPassed"]
            passed += ok
            failed += not ok
    return passed, failed


def main() -> int:
    kem_ok, kem_bad = mlkem_keygen()
    dsa_ok, dsa_bad = mldsa_sigver()
    print(f"ML-KEM-768 keyGen:        {kem_ok} passed, {kem_bad} failed")
    print(f"ML-DSA-65 pure sigVer:    {dsa_ok} passed, {dsa_bad} failed")
    print(
        "skipped: ML-KEM decap and ML-DSA sigGen need expanded private keys; "
        "the installed API imports seeds only. See audit/kat_expanded.py."
    )
    return 1 if kem_bad or dsa_bad else 0


if __name__ == "__main__":
    sys.exit(main())
