"""Expanded-key NIST ACVP checks through the OpenSSL command line.

The `cryptography` Python API imports ML-KEM and ML-DSA private keys from seeds
only, so the expanded-key decapsulation and signature-generation vectors cannot
be run through it. This script runs them through an OpenSSL 3.6+ CLI instead.

Contexts containing a NUL byte cannot be passed through argv; those signature
vectors are skipped here. They are still verified by `audit/kat.py` (sigVer),
and the audit report records a separate NUL-safe C run that matched all 15.

Run from the repo root:

    python3 audit/kat_expanded.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from kat import load

MLKEM_OID = "0609608648016503040402"
MLDSA_OID = "0609608648016503040312"


def der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 128:
        header = bytes([n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        header = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + header + body


def pkcs8(oid_hex: str, key: bytes) -> bytes:
    algorithm = der(0x30, bytes.fromhex(oid_hex))
    return der(0x30, der(0x02, b"\x00") + algorithm + der(0x04, der(0x04, key)))


def openssl(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["openssl", *args], capture_output=True)


def openssl_bytes(*args: bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run([b"openssl", *args], capture_output=True)


def key_pem(directory: Path, oid: str, raw: bytes) -> Path | None:
    der_path = directory / "key.der"
    pem_path = directory / "key.pem"
    der_path.write_bytes(pkcs8(oid, raw))
    result = openssl(
        "pkey", "-in", str(der_path), "-inform", "DER", "-out", str(pem_path)
    )
    return pem_path if result.returncode == 0 else None


def mlkem_decap(directory: Path) -> tuple[int, int]:
    data = load("mlkem_decap")
    passed = failed = 0
    for group in data["testGroups"]:
        if group["parameterSet"] != "ML-KEM-768":
            continue
        for test in group["tests"]:
            if "c" not in test or "k" not in test:
                continue
            pem = key_pem(directory, MLKEM_OID, bytes.fromhex(test["dk"]))
            if pem is None:
                failed += 1
                continue
            (directory / "ct.bin").write_bytes(bytes.fromhex(test["c"]))
            result = openssl(
                "pkeyutl",
                "-decap",
                "-inkey",
                str(pem),
                "-in",
                str(directory / "ct.bin"),
                "-out",
                str(directory / "ss.bin"),
            )
            if result.returncode != 0:
                failed += 1
                continue
            secret = (directory / "ss.bin").read_bytes()
            ok = secret.hex().lower() == test["k"].lower()
            passed += ok
            failed += not ok
    return passed, failed


def mldsa_siggen(directory: Path) -> tuple[int, int, int]:
    data = load("mldsa_siggen")
    passed = failed = skipped = 0
    for group in data["testGroups"]:
        if (
            group["parameterSet"] != "ML-DSA-65"
            or group["preHash"] != "pure"
            or group["externalMu"]
            or not group["deterministic"]
        ):
            continue
        for test in group["tests"]:
            context = bytes.fromhex(test["context"])
            if b"\x00" in context:
                skipped += 1
                continue
            pem = key_pem(directory, MLDSA_OID, bytes.fromhex(test["sk"]))
            if pem is None:
                failed += 1
                continue
            (directory / "msg.bin").write_bytes(bytes.fromhex(test["message"]))
            result = openssl_bytes(
                b"pkeyutl",
                b"-sign",
                b"-rawin",
                b"-inkey",
                str(pem).encode(),
                b"-in",
                str(directory / "msg.bin").encode(),
                b"-out",
                str(directory / "sig.bin").encode(),
                b"-pkeyopt",
                b"context-string:" + context,
                b"-pkeyopt",
                b"deterministic:1",
            )
            if result.returncode != 0:
                failed += 1
                continue
            signature = (directory / "sig.bin").read_bytes()
            ok = signature.hex().lower() == test["signature"].lower()
            passed += ok
            failed += not ok
    return passed, failed, skipped


def main() -> int:
    if shutil.which("openssl") is None:
        print("skipped: no openssl binary")
        return 0
    version = subprocess.run(
        ["openssl", "version"], capture_output=True, text=True, check=False
    ).stdout.strip()
    print(version)
    if "ML-KEM-768" not in subprocess.run(
        ["openssl", "list", "-kem-algorithms"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout:
        print("skipped: this OpenSSL has no ML-KEM-768")
        return 0

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        kem_ok, kem_bad = mlkem_decap(directory)
        dsa_ok, dsa_bad, dsa_skip = mldsa_siggen(directory)

    print(f"ML-KEM-768 decap:        {kem_ok} passed, {kem_bad} failed")
    print(
        f"ML-DSA-65 pure sigGen:   {dsa_ok} passed, {dsa_bad} failed, "
        f"{dsa_skip} skipped (NUL context cannot pass through argv)"
    )
    return 1 if kem_bad or dsa_bad else 0


if __name__ == "__main__":
    sys.exit(main())
