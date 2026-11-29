"""Local end-to-end demo of the hybrid PQC envelope.

Run from the repo root:

    python3 -m pqc_hybrid_poc
"""

from __future__ import annotations

import time
from dataclasses import replace

from . import (
    DecryptionError,
    Envelope,
    ReplayCache,
    ReplayError,
    SignatureError,
    decrypt_message,
    encrypt_message,
    generate_recipient_keypair,
    generate_signer_keypair,
)

CONTEXT = b"demo: alice -> bob"
MESSAGE = b"transfer 100 units to bob"


def main() -> None:
    bob_private, bob_public = generate_recipient_keypair()
    alice = generate_signer_keypair()
    mallory = generate_signer_keypair()
    alice_public = alice.public_key.public_bytes_raw()

    print("keys")
    print(f"  X-Wing public          {len(bob_public.to_bytes()):>5} bytes")
    print(f"  ML-KEM-768 public      {len(bob_public.mlkem):>5} bytes")
    print(f"  X25519 public          {len(bob_public.x25519):>5} bytes")
    print(f"  ML-DSA-65 public       {len(alice_public):>5} bytes")

    start = time.perf_counter()
    envelope_bytes = encrypt_message(
        MESSAGE,
        bob_public,
        alice.private_key,
        CONTEXT,
    )
    encrypt_ms = (time.perf_counter() - start) * 1000

    envelope = Envelope.from_bytes(envelope_bytes)
    binary_envelope = envelope.to_binary()
    print("\nalice -> bob")
    print(f"  plaintext              {len(MESSAGE):>5} bytes")
    print(f"  envelope (JSON)        {len(envelope_bytes):>5} bytes")
    print(f"  envelope (binary)      {len(binary_envelope):>5} bytes")
    print(f"  HPKE ciphertext        {len(envelope.hpke_ciphertext):>5} bytes")
    print(f"  ML-DSA signature       {len(envelope.signature):>5} bytes")
    print(f"  message ID             {len(envelope.message_id):>5} bytes")
    print(f"  encrypt time           {encrypt_ms:>5.2f} ms")

    start = time.perf_counter()
    plaintext = decrypt_message(
        envelope_bytes,
        bob_private,
        alice_public,
        CONTEXT,
    )
    decrypt_ms = (time.perf_counter() - start) * 1000
    print(f"  decrypt + verify time  {decrypt_ms:>5.2f} ms")
    print(f"  decrypted              {plaintext!r}")
    assert plaintext == MESSAGE
    assert (
        decrypt_message(binary_envelope, bob_private, alice_public, CONTEXT)
        == MESSAGE
    )

    tampered = replace(
        envelope,
        hpke_ciphertext=bytes([envelope.hpke_ciphertext[0] ^ 1])
        + envelope.hpke_ciphertext[1:],
    )
    try:
        decrypt_message(tampered.to_bytes(), bob_private, alice_public, CONTEXT)
    except SignatureError:
        print("\nrejected: tampered ciphertext (signature check)")
    else:
        raise SystemExit("FAIL: tampered ciphertext was accepted")

    charlie_private, _ = generate_recipient_keypair()
    try:
        decrypt_message(envelope_bytes, charlie_private, alice_public, CONTEXT)
    except DecryptionError:
        print("rejected: wrong recipient key (AEAD check)")
    else:
        raise SystemExit("FAIL: wrong recipient key was accepted")

    forged = encrypt_message(MESSAGE, bob_public, mallory.private_key, CONTEXT)
    try:
        decrypt_message(
            forged,
            bob_private,
            alice_public,
            CONTEXT,
        )
    except SignatureError:
        print("rejected: unexpected signer key (pinned key check)")
    else:
        raise SystemExit("FAIL: unexpected signer was accepted")

    cache = ReplayCache()
    decrypt_message(envelope_bytes, bob_private, alice_public, CONTEXT, cache)
    try:
        decrypt_message(envelope_bytes, bob_private, alice_public, CONTEXT, cache)
    except ReplayError:
        print("rejected: replayed message ID (replay cache)")
    else:
        raise SystemExit("FAIL: replayed message was accepted")

    print("\nall checks passed")


if __name__ == "__main__":
    main()
