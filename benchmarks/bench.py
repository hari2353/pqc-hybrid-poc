"""Benchmark the POC envelope against classical and post-quantum schemes.

Run from the repo root:

    python3 benchmarks/bench.py

The numbers are local, single-process Python measurements. They include
Python and JSON/base64 overhead, so use them for relative comparison only.
"""

from __future__ import annotations

import argparse
import os
import platform
import statistics
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives import hashes, hpke, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pqc_hybrid_poc import (  # noqa: E402
    Envelope,
    decrypt_message,
    encrypt_message,
    generate_recipient_keypair,
    generate_signer_keypair,
)

CONTEXT = b"benchmark: alice -> bob"
INFO = b"pqc-hybrid-poc-benchmark-v2"
MESSAGE = b"transfer 100 units to bob"
HEADER = b"pqc-hybrid-poc benchmark header" * 32
DER = serialization.Encoding.DER
PEM = serialization.Encoding.PEM
PKCS8 = serialization.PrivateFormat.PKCS8
SPKI = serialization.PublicFormat.SubjectPublicKeyInfo
NO_ENCRYPTION = serialization.NoEncryption()


@dataclass
class Scheme:
    name: str
    security: str
    recipient_pk: int
    recipient_sk: int
    ciphertext: int
    signature: int
    signer_pk: int
    wire: int
    seal: Callable[[bytes], bytes]
    open: Callable[[bytes], bytes]
    sign: Callable[[bytes], bytes]
    verify: Callable[[bytes, bytes], None]

    @property
    def crypto_total(self) -> int:
        return self.ciphertext + self.signature + self.signer_pk


@dataclass
class Timing:
    median_ms: float
    p95_ms: float
    ops_per_second: float
    spread_ms: float = 0.0


def _measure(
    fn: Callable[[], object], iterations: int, repeat: int = 1
) -> Timing:
    medians: list[float] = []
    samples: list[int] = []
    for _ in range(repeat):
        for _ in range(5):
            fn()
        run: list[int] = []
        for _ in range(iterations):
            start = time.perf_counter_ns()
            fn()
            run.append(time.perf_counter_ns() - start)
        run.sort()
        medians.append(statistics.median(run) / 1e6)
        samples.extend(run)
    samples.sort()
    median = statistics.median(medians)
    p95 = samples[min(len(samples) - 1, int(0.95 * (len(samples) - 1)))] / 1e6
    ops = 1e9 / statistics.mean(samples)
    spread = (max(medians) - min(medians)) / 2
    return Timing(median, p95, ops, spread)


def _ms(timing: Timing) -> str:
    if timing.spread_ms:
        return f"{timing.median_ms:.3f} ± {timing.spread_ms:.3f} ms"
    return f"{timing.median_ms:.3f} ms"


def _hpke_scheme(
    name: str,
    security: str,
    kem: hpke.KEM,
    kdf: hpke.KDF,
    recipient_private: object,
    recipient_public: object,
    recipient_pk: int,
    recipient_sk: int,
    signer_private: object,
    signer_public: object,
    signer_pk: int,
    message: bytes,
) -> Scheme:
    suite = hpke.Suite(kem, kdf, hpke.AEAD.AES_256_GCM)
    ciphertext_len = hpke.KEM.enc_length(kem) + len(message) + 16
    signature_len = len(signer_private.sign(HEADER))
    signer_pk_bytes = signer_public.public_bytes_raw()

    def seal(plaintext: bytes) -> bytes:
        ciphertext = suite.encrypt(plaintext, recipient_public, INFO)
        signature = signer_private.sign(ciphertext)
        return ciphertext + signature + signer_pk_bytes

    def open_envelope(envelope: bytes) -> bytes:
        ciphertext = envelope[:ciphertext_len]
        signature = envelope[ciphertext_len : ciphertext_len + signature_len]
        signer_public.verify(signature, ciphertext)
        return suite.decrypt(ciphertext, recipient_private, INFO)

    def verify(data: bytes, signature: bytes) -> None:
        signer_public.verify(signature, data)

    return Scheme(
        name=name,
        security=security,
        recipient_pk=recipient_pk,
        recipient_sk=recipient_sk,
        ciphertext=ciphertext_len,
        signature=signature_len,
        signer_pk=signer_pk,
        wire=ciphertext_len + signature_len + signer_pk,
        seal=seal,
        open=open_envelope,
        sign=signer_private.sign,
        verify=verify,
    )


def _poc_scheme(message: bytes, binary: bool = False) -> Scheme:
    recipient_private, recipient_public = generate_recipient_keypair()
    signer = generate_signer_keypair()
    signer_public = signer.public_key.public_bytes_raw()

    def seal(plaintext: bytes) -> bytes:
        return encrypt_message(
            plaintext,
            recipient_public,
            signer.private_key,
            CONTEXT,
            binary=binary,
        )

    def open_envelope(envelope: bytes) -> bytes:
        return decrypt_message(
            envelope,
            recipient_private,
            signer_public,
            CONTEXT,
        )

    def verify(data: bytes, signature: bytes) -> None:
        signer.public_key.verify(signature, data)

    wire = seal(message)
    envelope = (
        Envelope.from_binary(wire) if binary else Envelope.from_bytes(wire)
    )
    return Scheme(
        name=(
            "POC v3: X-Wing + ML-DSA-65 (binary)"
            if binary
            else "POC v2: X-Wing + ML-DSA-65 (JSON)"
        ),
        security="128-bit classical / NIST-3 PQ",
        recipient_pk=len(recipient_public.to_bytes()),
        recipient_sk=len(recipient_private.to_bytes()),
        ciphertext=len(envelope.hpke_ciphertext),
        signature=len(envelope.signature),
        signer_pk=len(envelope.signer_public_key),
        wire=len(wire),
        seal=seal,
        open=open_envelope,
        sign=signer.private_key.sign,
        verify=verify,
    )


def _xwing_mldsa_scheme(message: bytes) -> Scheme:
    mlkem_key = mlkem.MLKEM768PrivateKey.generate()
    x_key = x25519.X25519PrivateKey.generate()
    recipient_private = hpke.MLKEM768X25519PrivateKey(mlkem_key, x_key)
    recipient_public = recipient_private.public_key()
    signer = mldsa.MLDSA65PrivateKey.generate()
    return _hpke_scheme(
        "HPKE X-Wing + ML-DSA-65",
        "128-bit classical / NIST-3 PQ",
        hpke.KEM.MLKEM768_X25519,
        hpke.KDF.HKDF_SHA256,
        recipient_private,
        recipient_public,
        len(mlkem_key.public_key().public_bytes_raw())
        + len(x_key.public_key().public_bytes_raw()),
        len(mlkem_key.private_bytes_raw()) + len(x_key.private_bytes_raw()),
        signer,
        signer.public_key(),
        len(signer.public_key().public_bytes_raw()),
        message,
    )


def _x25519_mldsa_scheme(message: bytes) -> Scheme:
    recipient_private = x25519.X25519PrivateKey.generate()
    recipient_public = recipient_private.public_key()
    signer = mldsa.MLDSA65PrivateKey.generate()
    return _hpke_scheme(
        "HPKE X25519 + ML-DSA-65",
        "128-bit classical KEM / NIST-3 PQ auth",
        hpke.KEM.X25519,
        hpke.KDF.HKDF_SHA256,
        recipient_private,
        recipient_public,
        32,
        32,
        signer,
        signer.public_key(),
        len(signer.public_key().public_bytes_raw()),
        message,
    )


def _mlkem_mldsa_scheme(message: bytes) -> Scheme:
    recipient_private = mlkem.MLKEM768PrivateKey.generate()
    recipient_public = recipient_private.public_key()
    signer = mldsa.MLDSA65PrivateKey.generate()
    return _hpke_scheme(
        "HPKE ML-KEM-768 + ML-DSA-65",
        "NIST-3 PQ KEM + auth",
        hpke.KEM.MLKEM768,
        hpke.KDF.HKDF_SHA256,
        recipient_private,
        recipient_public,
        len(recipient_public.public_bytes_raw()),
        len(recipient_private.private_bytes_raw()),
        signer,
        signer.public_key(),
        len(signer.public_key().public_bytes_raw()),
        message,
    )


def _xwing_ed25519_scheme(message: bytes) -> Scheme:
    mlkem_key = mlkem.MLKEM768PrivateKey.generate()
    x_key = x25519.X25519PrivateKey.generate()
    recipient_private = hpke.MLKEM768X25519PrivateKey(mlkem_key, x_key)
    recipient_public = recipient_private.public_key()
    signer = ed25519.Ed25519PrivateKey.generate()
    return _hpke_scheme(
        "HPKE X-Wing + Ed25519",
        "128-bit classical auth / NIST-3 PQ KEM",
        hpke.KEM.MLKEM768_X25519,
        hpke.KDF.HKDF_SHA256,
        recipient_private,
        recipient_public,
        len(mlkem_key.public_key().public_bytes_raw())
        + len(x_key.public_key().public_bytes_raw()),
        len(mlkem_key.private_bytes_raw()) + len(x_key.private_bytes_raw()),
        signer,
        signer.public_key(),
        len(signer.public_key().public_bytes_raw()),
        message,
    )


def _mlkem1024_mldsa87_scheme(message: bytes) -> Scheme:
    mlkem_key = mlkem.MLKEM1024PrivateKey.generate()
    p384_key = ec.generate_private_key(ec.SECP384R1())
    recipient_private = hpke.MLKEM1024P384PrivateKey(mlkem_key, p384_key)
    recipient_public = recipient_private.public_key()
    signer = mldsa.MLDSA87PrivateKey.generate()
    return _hpke_scheme(
        "HPKE ML-KEM-1024/P-384 + ML-DSA-87",
        "192-bit classical / NIST-5 PQ",
        hpke.KEM.MLKEM1024_P384,
        hpke.KDF.HKDF_SHA384,
        recipient_private,
        recipient_public,
        len(mlkem_key.public_key().public_bytes_raw())
        + len(
            p384_key.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
        ),
        len(mlkem_key.private_bytes_raw())
        + len(
            p384_key.private_bytes(
                DER,
                PKCS8,
                NO_ENCRYPTION,
            )
        ),
        signer,
        signer.public_key(),
        len(signer.public_key().public_bytes_raw()),
        message,
    )


def _rsa_scheme(message: bytes) -> Scheme:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    public_key_bytes = public_key.public_bytes(DER, SPKI)
    private_key_bytes = private_key.private_bytes(DER, PKCS8, NO_ENCRYPTION)
    oaep = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )
    pss = padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.DIGEST_LENGTH,
    )
    rsa_ciphertext_len = private_key.key_size // 8
    signature_len = rsa_ciphertext_len
    nonce_len = 12
    aes_ciphertext_len = len(message) + 16
    header_len = rsa_ciphertext_len + nonce_len + aes_ciphertext_len

    def sign(data: bytes) -> bytes:
        return private_key.sign(data, pss, hashes.SHA256())

    def verify(data: bytes, signature: bytes) -> None:
        public_key.verify(signature, data, pss, hashes.SHA256())

    def seal(plaintext: bytes) -> bytes:
        key = os.urandom(32)
        rsa_ciphertext = public_key.encrypt(key, oaep)
        nonce = os.urandom(nonce_len)
        aes_ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
        header = rsa_ciphertext + nonce + aes_ciphertext
        return header + sign(header) + public_key_bytes

    def open_envelope(envelope: bytes) -> bytes:
        header = envelope[:header_len]
        signature = envelope[header_len : header_len + signature_len]
        verify(header, signature)
        rsa_ciphertext = header[:rsa_ciphertext_len]
        nonce = header[rsa_ciphertext_len : rsa_ciphertext_len + nonce_len]
        aes_ciphertext = header[rsa_ciphertext_len + nonce_len :]
        key = private_key.decrypt(rsa_ciphertext, oaep)
        return AESGCM(key).decrypt(nonce, aes_ciphertext, None)

    return Scheme(
        name="RSA-2048 OAEP + RSA-PSS",
        security="~112-bit classical, not PQ",
        recipient_pk=len(public_key_bytes),
        recipient_sk=len(private_key_bytes),
        ciphertext=header_len,
        signature=signature_len,
        signer_pk=len(public_key_bytes),
        wire=len(seal(message)),
        seal=seal,
        open=open_envelope,
        sign=sign,
        verify=verify,
    )


def _ecies_scheme(message: bytes) -> Scheme:
    recipient_private = ec.generate_private_key(ec.SECP256R1())
    recipient_public = recipient_private.public_key()
    recipient_public_bytes = recipient_public.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    recipient_private_bytes = recipient_private.private_bytes(
        DER, PKCS8, NO_ENCRYPTION
    )
    signer_private = ec.generate_private_key(ec.SECP256R1())
    signer_public = signer_private.public_key()
    signer_public_bytes = signer_public.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    ephemeral_public_len = 65
    nonce_len = 12
    aes_ciphertext_len = len(message) + 16
    header_len = ephemeral_public_len + nonce_len + aes_ciphertext_len
    signature_len = len(
        signer_private.sign(HEADER, ec.ECDSA(hashes.SHA256()))
    )

    def derive_key(shared: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=INFO,
        ).derive(shared)

    def sign(data: bytes) -> bytes:
        return signer_private.sign(data, ec.ECDSA(hashes.SHA256()))

    def verify(data: bytes, signature: bytes) -> None:
        signer_public.verify(signature, data, ec.ECDSA(hashes.SHA256()))

    def seal(plaintext: bytes) -> bytes:
        ephemeral = ec.generate_private_key(ec.SECP256R1())
        ephemeral_public = ephemeral.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        key = derive_key(ephemeral.exchange(ec.ECDH(), recipient_public))
        nonce = os.urandom(nonce_len)
        aes_ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
        header = ephemeral_public + nonce + aes_ciphertext
        signature = sign(header)
        return (
            header
            + len(signature).to_bytes(2, "big")
            + signature
            + signer_public_bytes
        )

    def open_envelope(envelope: bytes) -> bytes:
        header = envelope[:header_len]
        signature_len_offset = header_len
        signature_len_value = int.from_bytes(
            envelope[signature_len_offset : signature_len_offset + 2], "big"
        )
        signature_start = signature_len_offset + 2
        signature = envelope[
            signature_start : signature_start + signature_len_value
        ]
        verify(header, signature)
        ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), header[:ephemeral_public_len]
        )
        nonce = header[ephemeral_public_len : ephemeral_public_len + nonce_len]
        aes_ciphertext = header[ephemeral_public_len + nonce_len :]
        key = derive_key(recipient_private.exchange(ec.ECDH(), ephemeral_public))
        return AESGCM(key).decrypt(nonce, aes_ciphertext, None)

    return Scheme(
        name="P-256 ECIES + ECDSA",
        security="128-bit classical, not PQ",
        recipient_pk=len(recipient_public_bytes),
        recipient_sk=len(recipient_private_bytes),
        ciphertext=header_len,
        signature=signature_len,
        signer_pk=len(signer_public_bytes),
        wire=len(seal(message)),
        seal=seal,
        open=open_envelope,
        sign=sign,
        verify=verify,
    )


def _build_schemes(message: bytes) -> list[Scheme]:
    return [
        _poc_scheme(message),
        _poc_scheme(message, binary=True),
        _xwing_mldsa_scheme(message),
        _x25519_mldsa_scheme(message),
        _mlkem_mldsa_scheme(message),
        _xwing_ed25519_scheme(message),
        _rsa_scheme(message),
        _ecies_scheme(message),
        _mlkem1024_mldsa87_scheme(message),
    ]


def _format_table(
    schemes: list[Scheme], iterations: int, repeat: int = 1
) -> str:
    size_rows = [
        "| Scheme | Security | Recipient pk | Recipient sk | Ciphertext | "
        "Signature | Signer pk | Crypto total | Wire |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    perf_rows = [
        "| Scheme | Seal median | Open median | Seal vs P-256 | Open vs P-256 | "
        "Seal ops/s | Open ops/s | Sign median | Verify median |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    timings = []
    for scheme in schemes:
        seal_timing = _measure(
            lambda s=scheme: s.seal(MESSAGE), iterations, repeat
        )
        envelope = scheme.seal(MESSAGE)
        open_timing = _measure(
            lambda s=scheme, e=envelope: s.open(e), iterations, repeat
        )
        signature = scheme.sign(HEADER)
        sign_timing = _measure(
            lambda s=scheme: s.sign(HEADER), iterations, repeat
        )
        verify_timing = _measure(
            lambda s=scheme, sig=signature: s.verify(HEADER, sig),
            iterations,
            repeat,
        )
        timings.append(
            (scheme, seal_timing, open_timing, sign_timing, verify_timing)
        )
        size_rows.append(
            f"| {scheme.name} | {scheme.security} | {scheme.recipient_pk} | "
            f"{scheme.recipient_sk} | {scheme.ciphertext} | {scheme.signature} | "
            f"{scheme.signer_pk} | {scheme.crypto_total} | {scheme.wire} |"
        )

    baseline = next(
        (row for row in timings if row[0].name.startswith("P-256")), None
    )
    base_seal = baseline[1].median_ms if baseline else 1.0
    base_open = baseline[2].median_ms if baseline else 1.0
    for scheme, seal, open_, sign, verify in timings:
        perf_rows.append(
            f"| {scheme.name} | {_ms(seal)} | {_ms(open_)} | "
            f"{seal.median_ms / base_seal:.2f}x | "
            f"{open_.median_ms / base_open:.2f}x | "
            f"{seal.ops_per_second:,.0f} | {open_.ops_per_second:,.0f} | "
            f"{_ms(sign)} | {_ms(verify)} |"
        )
    return "\n".join(size_rows) + "\n\n" + "\n".join(perf_rows)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()

    schemes = _build_schemes(MESSAGE)
    table = _format_table(schemes, args.iterations, args.repeat)
    header = (
        "# Benchmark results\n\n"
        f"- Generated: {datetime.now(UTC).isoformat()}\n"
        f"- Python: {platform.python_version()}\n"
        f"- cryptography: {cryptography.__version__}\n"
        f"- Platform: {platform.platform()}\n"
        f"- Message: {len(MESSAGE)} bytes\n"
        f"- Iterations: {args.iterations}\n"
        f"- Repeats: {args.repeat}\n\n"
        "Sizes are bytes. `Crypto total` is ciphertext + signature + signer "
        "public key. `Wire` is the actual envelope for the POC and raw "
        "concatenation for the other rows. Timings are local and include "
        "Python overhead. Absolute times are machine-specific; the `vs P-256` "
        "ratios are the portable comparison. `±` is the half-range of the "
        "per-repeat medians.\n\n"
    )
    output = header + table + "\n"
    print(output)
    if not args.no_write:
        path = Path(__file__).resolve().parent / "results.md"
        path.write_text(output, encoding="utf-8")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
