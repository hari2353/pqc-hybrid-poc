# pqc-hybrid-poc

[![tests](https://github.com/hari2353/pqc-hybrid-poc/actions/workflows/tests.yml/badge.svg)](https://github.com/hari2353/pqc-hybrid-poc/actions/workflows/tests.yml)

A small, local, end-to-end post-quantum cryptography proof of concept.

**Construction:** X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM, with
ML-DSA-65 signatures over the envelope header.

**Status:** demonstration only. Not production cryptography.

## Why hybrid

A hybrid key exchange stays secure if **either** X25519 or ML-KEM-768 holds.
That protects against:

- a future quantum computer running Shor's algorithm against X25519;
- a yet-unknown classical break of ML-KEM.

It also demonstrates crypto-agility: the envelope format names its version and
can be extended without changing the application payload.

This repo does **not** assume that RSA or ECC is broken today. No public
polynomial-time classical factoring algorithm exists. The point is migration
mechanics, not a response to unverified rumors.

## What it does

1. Bob publishes an X25519 public key and an ML-KEM-768 public key.
2. Alice generates an ephemeral X25519 keypair and encapsulates a shared
   secret to Bob's ML-KEM key.
3. Both shared secrets are concatenated and passed through HKDF-SHA256. The
   transcript (recipient keys, ephemeral key, ML-KEM ciphertext, context) is
   the HKDF salt and the AES-GCM associated data.
4. Alice encrypts with AES-256-GCM and a random 12-byte nonce.
5. Alice signs the canonical envelope header with ML-DSA-65.
6. Bob pins Alice's ML-DSA public key, verifies the signature, checks the
   context, derives the same key, and decrypts.

The signer key is **required** at decryption. The verifier never trusts the
key embedded in the envelope.

## Run it

Requires Python 3.10+ and `cryptography` 50+ (OpenSSL 3.5+ with ML-KEM and
ML-DSA enabled).

```bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 -m pqc_hybrid_poc
```

Expected demo output:

```text
keys
  X25519 public             32 bytes
  ML-KEM-768 public       1184 bytes
  ML-DSA-65 public        1952 bytes

alice -> bob
  plaintext                 25 bytes
  envelope                8712 bytes
  ML-KEM ciphertext       1088 bytes
  ML-DSA signature        3309 bytes
  encrypt time            0.83 ms
  decrypt + verify time   0.23 ms
  decrypted              b'transfer 100 units to bob'

rejected: tampered ciphertext (signature check)
rejected: wrong recipient key (AEAD check)
rejected: unexpected signer key (pinned key check)

all checks passed
```

Timings are machine-dependent.

## API

```python
from pqc_hybrid_poc import (
    decrypt_message,
    encrypt_message,
    generate_recipient_keypair,
    generate_signer_keypair,
)

bob_private, bob_public = generate_recipient_keypair()
alice = generate_signer_keypair()
alice_public = alice.public_key.public_bytes_raw()

envelope = encrypt_message(
    b"hello",
    bob_public,
    alice.private_key,
    b"demo: alice -> bob",
)

plaintext = decrypt_message(
    envelope,
    bob_private,
    alice_public,
    b"demo: alice -> bob",
)
```

## Tests

Sixteen tests, all stdlib `unittest`:

- round trip returns the original plaintext;
- wrong recipient key is rejected;
- tampered ciphertext is rejected;
- tampered signature is rejected;
- wrong context is rejected;
- unexpected signer key is rejected;
- envelope serialization round-trips;
- invalid envelopes cannot be serialized;
- oversized message, context, and envelope are rejected;
- unknown and duplicate envelope fields are rejected;
- invalid base64 is rejected;
- wrong-length nonce and short ciphertext are rejected.

GitHub Actions runs the suite and the demo on Python 3.12 and 3.13.

## Input limits

| Limit | Value |
|---|---:|
| Plaintext | 1 MiB |
| Envelope | 2 MiB |
| Context | 1024 bytes |

The parser also rejects unknown fields, duplicate JSON keys, non-canonical
base64, wrong-length keys, nonces, signatures, and short ciphertexts. These
are POC-level guards, not a substitute for protocol-level denial-of-service
protection.

## Sizes

| Item | Bytes |
|---|---:|
| X25519 public key | 32 |
| ML-KEM-768 public key | 1184 |
| ML-KEM-768 ciphertext | 1088 |
| ML-KEM-768 shared secret | 32 |
| ML-DSA-65 public key | 1952 |
| ML-DSA-65 signature | 3309 |
| Envelope for a 25-byte message | 8712 |

The envelope is JSON with base64 fields. That is convenient for a POC, not
compact.

## Security properties

- **Confidentiality** if X25519 or ML-KEM-768 remains secure.
- **Integrity** from AES-256-GCM and the ML-DSA-65 signature.
- **Sender authentication** when the expected ML-DSA-65 key is pinned
  out-of-band, as the API requires.
- **Context binding**: the context string is signed, used as HKDF info, and
  used as AES-GCM associated data.
- **Per-message keys**: both the X25519 keypair and the ML-KEM encapsulation
  are fresh for every message.

## Limitations

This is a POC. It is not production cryptography.

- No key storage, rotation, revocation, or trust-on-first-use.
- No forward secrecy against compromise of Bob's long-term private keys.
- No metadata protection.
- No formal verification of the hybrid combiner or the envelope format.
- No side-channel or fault-injection review.
- No streaming; the whole message is buffered.
- The JSON/base64 envelope is large and not canonical across languages.
- ML-DSA-65 signatures are large (3309 bytes).
- The security of ML-KEM and ML-DSA rests on the underlying lattice
  assumptions and on the implementation in OpenSSL.

Before production use: use a reviewed hybrid KEM combiner, a reviewed
protocol, audited key management, and independent security review.

## References

- NIST FIPS 203, ML-KEM: <https://csrc.nist.gov/pubs/fips/203/final>
- NIST FIPS 204, ML-DSA: <https://csrc.nist.gov/pubs/fips/204/final>
- NIST Post-Quantum Cryptography project:
  <https://csrc.nist.gov/projects/post-quantum-cryptography>
- `cryptography` ML-KEM docs:
  <https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/>
- `cryptography` ML-DSA docs:
  <https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/>
