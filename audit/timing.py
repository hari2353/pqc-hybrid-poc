"""Timing smoke test for the POC's primitives.

This is not a side-channel audit. It only checks for gross timing differences
between a valid and an invalid input on the same machine. It does not test
cache timing, power, EM, faults, or a remote attacker, and it does not use
dudect/TVLA. Treat the output as a smoke test, not a security result.

Run from the repo root:

    python3 audit/timing.py
"""

from __future__ import annotations

import argparse
import contextlib
import math
import statistics
import time
from collections.abc import Callable
from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqc_hybrid_poc import (
    SIGN_PREFIX,
    Envelope,
    decrypt_message,
    encrypt_message,
    generate_recipient_keypair,
    generate_signer_keypair,
)


def welch_t(a: list[int], b: list[int]) -> float:
    va = statistics.variance(a)
    vb = statistics.variance(b)
    denom = math.sqrt(va / len(a) + vb / len(b))
    return (statistics.mean(a) - statistics.mean(b)) / denom if denom else 0.0


def measure(
    name: str,
    good: Callable[[], object],
    bad: Callable[[], object],
    samples: int,
    expected_variance: bool = False,
) -> None:
    good_times: list[int] = []
    bad_times: list[int] = []
    for _ in range(samples):
        start = time.perf_counter_ns()
        good()
        good_times.append(time.perf_counter_ns() - start)
        start = time.perf_counter_ns()
        bad()
        bad_times.append(time.perf_counter_ns() - start)

    gm = statistics.median(good_times)
    bm = statistics.median(bad_times)
    ratio = bm / gm if gm else float("inf")
    t = welch_t(good_times, bad_times)
    gross = ratio > 1.2 and abs(t) > 10 and abs(bm - gm) > 1000
    flag = "" if not gross else "  <-- gross difference"
    if gross and expected_variance:
        flag += " (expected for rejection sampling)"
    print(
        f"{name:34s} valid {gm / 1000:8.2f} us  invalid {bm / 1000:8.2f} us  "
        f"ratio {ratio:5.2f}  Welch t {t:7.2f}{flag}"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=2000)
    args = parser.parse_args()

    # ML-KEM decapsulation: implicit rejection on an invalid ciphertext.
    kem_sk = mlkem.MLKEM768PrivateKey.generate()
    _, kem_ct = kem_sk.public_key().encapsulate()
    bad_kem_ct = bytes([kem_ct[0] ^ 1]) + kem_ct[1:]
    measure(
        "ML-KEM-768 decap",
        lambda: kem_sk.decapsulate(kem_ct),
        lambda: kem_sk.decapsulate(bad_kem_ct),
        args.samples,
    )

    # ML-DSA signing: variable-time rejection sampling is expected; report it.
    dsa_sk = mldsa.MLDSA65PrivateKey.generate()
    measure(
        "ML-DSA-65 sign",
        lambda: dsa_sk.sign(b"a" * 32),
        lambda: dsa_sk.sign(b"b" * 32),
        args.samples,
        expected_variance=True,
    )

    # AES-256-GCM: valid tag versus a corrupted tag.
    aead = AESGCM(b"k" * 32)
    nonce = b"n" * 12
    aad = b"ad"
    ct = aead.encrypt(nonce, b"message", aad)
    bad_ct = ct[:-1] + bytes([ct[-1] ^ 1])

    def bad_open() -> None:
        with contextlib.suppress(Exception):
            aead.decrypt(nonce, bad_ct, aad)

    measure(
        "AES-256-GCM open",
        lambda: aead.decrypt(nonce, ct, aad),
        bad_open,
        args.samples,
    )

    # Full POC envelope: valid open versus a corrupted, re-signed ciphertext.
    recipient_sk, recipient_pk = generate_recipient_keypair()
    signer = generate_signer_keypair()
    envelope = encrypt_message(b"timing smoke test", recipient_pk, signer.private_key)
    parsed = Envelope.from_bytes(envelope)
    corrupted = parsed.hpke_ciphertext[:-1] + bytes([parsed.hpke_ciphertext[-1] ^ 1])
    unsigned = replace(parsed, hpke_ciphertext=corrupted, signature=b"")
    bad_envelope = replace(
        unsigned,
        signature=signer.private_key.sign(SIGN_PREFIX + unsigned.header_bytes()),
    ).to_bytes()

    def bad_poc_open() -> None:
        with contextlib.suppress(Exception):
            decrypt_message(
                bad_envelope,
                recipient_sk,
                signer.public_key.public_bytes_raw(),
            )

    measure(
        "POC envelope open",
        lambda: decrypt_message(
            envelope,
            recipient_sk,
            signer.public_key.public_bytes_raw(),
        ),
        bad_poc_open,
        args.samples,
    )

    print(
        "\nSmoke test only: no cache, power, EM, fault, or remote-timing analysis."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
