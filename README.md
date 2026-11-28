# pqc-hybrid-poc

[![tests](https://github.com/hari2353/pqc-hybrid-poc/actions/workflows/tests.yml/badge.svg)](https://github.com/hari2353/pqc-hybrid-poc/actions/workflows/tests.yml)

A small, local, end-to-end post-quantum cryptography reference implementation.

**Construction:** HPKE (RFC 9180) with the X-Wing KEM (ML-KEM-768 + X25519),
HKDF-SHA256, and AES-256-GCM, plus ML-DSA-65 signatures over the canonical
envelope header.

**Status:** production-candidate reference code. Not audited, not production
cryptography, do not use it to protect real data.

## Why hybrid

X-Wing combines ML-KEM-768 and X25519 so the key exchange stays secure if
**either** component holds. That protects against:

- a future quantum computer running Shor's algorithm against X25519;
- a yet-unknown classical break of ML-KEM.

The construction is a standard, reviewed combiner (X-Wing, used by HPKE)
instead of a hand-rolled concatenation.

This repo does **not** assume RSA or ECC is broken today. No public
polynomial-time classical factoring algorithm exists; see
[`PROOF-AUDIT.md`](PROOF-AUDIT.md) for the 2026 claims and what was actually
checked.

## What it does

1. Bob publishes an X-Wing public key (ML-KEM-768 key followed by an X25519
   key) and keeps the private half.
2. Alice runs HPKE base mode: `Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256,
   AEAD.AES_256_GCM)`, with `info` binding the context, the recipient key, and
   a 16-byte message ID.
3. Alice signs the canonical envelope header with ML-DSA-65.
4. Bob pins Alice's ML-DSA public key, verifies the signature, checks the
   context and message ID, then decrypts.
5. An optional replay cache rejects a message ID seen before.

The signer key is **required** at decryption. The verifier never trusts the
key embedded in the envelope. HPKE base mode is sender-anonymous, so the
signature is what authenticates Alice.

## Run it

Requires Python 3.12+ and `cryptography` 50.0.2 (OpenSSL 3.5+ with ML-KEM and
ML-DSA enabled).

```bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 -m pqc_hybrid_poc
```

Expected demo output:

```text
keys
  X-Wing public           1216 bytes
  ML-KEM-768 public       1184 bytes
  X25519 public             32 bytes
  ML-DSA-65 public        1952 bytes

alice -> bob
  plaintext                 25 bytes
  envelope                8699 bytes
  HPKE ciphertext         1161 bytes
  ML-DSA signature        3309 bytes
  message ID                16 bytes
  encrypt time            0.57 ms
  decrypt + verify time   0.18 ms
  decrypted              b'transfer 100 units to bob'

rejected: tampered ciphertext (signature check)
rejected: wrong recipient key (AEAD check)
rejected: unexpected signer key (pinned key check)
rejected: replayed message ID (replay cache)

all checks passed
```

Timings are machine-dependent.

## API

```python
from pqc_hybrid_poc import (
    ReplayCache,
    RecipientPrivateKey,
    RecipientPublicKey,
    SignerKeypair,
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

cache = ReplayCache()
plaintext = decrypt_message(
    envelope,
    bob_private,
    alice_public,
    b"demo: alice -> bob",
    cache,
)

# Key serialization
bob_private_bytes = bob_private.to_bytes()
restored = RecipientPrivateKey.from_bytes(bob_private_bytes)
assert restored.public_key == bob_public
```

## Tests

Twenty-seven tests, all stdlib `unittest`, plus `ruff` and `mypy --strict` in
CI:

- round trip returns the original plaintext;
- wrong recipient key is rejected;
- tampered ciphertext and signature are rejected;
- wrong context is rejected;
- unexpected signer key is rejected;
- envelope serialization round-trips and invalid envelopes cannot be written;
- oversized message, context, and envelope are rejected;
- unknown and duplicate envelope fields are rejected;
- non-canonical base64 and wrong-length fields are rejected;
- recipient and signer key serialization round-trip;
- replay cache rejects repeats, allows distinct messages, and evicts oldest;
- 200 random single-bit mutations never crash the parser or return wrong
  plaintext.

GitHub Actions runs tests, lint, type checks, and a benchmark smoke test on
Python 3.12 and 3.13.

## Input limits

| Limit | Value |
|---|---:|
| Plaintext | 1 MiB |
| Envelope | 2 MiB |
| Context | 1024 bytes |
| Message ID | 16 bytes |

The parser also rejects unknown fields, duplicate JSON keys, non-canonical
base64, wrong-length keys, signatures, and short ciphertexts. These are
reference-level guards, not a substitute for protocol-level denial-of-service
protection.

## Sizes

| Item | Bytes |
|---|---:|
| X-Wing public key (ML-KEM-768 + X25519) | 1216 |
| X-Wing private key | 96 |
| ML-KEM-768 ciphertext | 1088 |
| HPKE encapsulated key (`enc`) | 1120 |
| ML-DSA-65 public key | 1952 |
| ML-DSA-65 signature | 3309 |
| Envelope for a 25-byte message | 8699 |

The envelope is JSON with base64 fields. That is convenient for a reference
implementation, not compact. A binary encoding would cut the wire size by
roughly a quarter.

## Benchmarks

`benchmarks/bench.py` measures the POC against classical and post-quantum
alternatives on the same machine and message. Full tables:
[`benchmarks/results.md`](benchmarks/results.md).

| Scheme | Wire (bytes) | Seal median | Open median |
|---|---:|---:|---:|
| POC v2: X-Wing + ML-DSA-65 | 8707 | 0.34 ms | 0.14 ms |
| HPKE X-Wing + ML-DSA-65 | 6422 | 0.42 ms | 0.11 ms |
| HPKE X25519 + ML-DSA-65 | 5334 | 0.30 ms | 0.09 ms |
| HPKE ML-KEM-768 + ML-DSA-65 | 6390 | 0.33 ms | 0.09 ms |
| HPKE X-Wing + Ed25519 | 1257 | 0.06 ms | 0.07 ms |
| RSA-2048 OAEP + RSA-PSS | 859 | 0.32 ms | 0.32 ms |
| P-256 ECIES + ECDSA | 255 | 0.05 ms | 0.07 ms |
| HPKE ML-KEM-1024/P-384 + ML-DSA-87 | 8925 | 0.58 ms | 0.27 ms |

Numbers are local Python measurements including JSON/base64 overhead. Use
them for relative comparison, not as hardware-independent absolutes.

The size cost of post-quantum authentication is the dominant term: ML-DSA-65
adds 3309 signature bytes and 1952 public-key bytes, while Ed25519 adds 64 and
32. That is the price of quantum-resistant sender authentication today.

## Security properties

- **Confidentiality** if X25519 or ML-KEM-768 remains secure (X-Wing combiner).
- **Integrity** from AES-256-GCM inside HPKE and the ML-DSA-65 signature.
- **Sender authentication** when the expected ML-DSA-65 key is pinned
  out-of-band, as the API requires.
- **Context and recipient binding**: the HPKE `info` field commits to the
  context, recipient public key, and message ID.
- **Replay detection** when a `ReplayCache` is supplied.
- **Per-message keys**: HPKE encapsulation is fresh for every message.

## Limitations

This is a reference implementation, not production cryptography.

- No key storage, rotation, revocation, or trust-on-first-use.
- No forward secrecy against compromise of Bob's long-term private keys.
- No metadata protection.
- The replay cache is in-process and in-memory; a real deployment needs a
  shared, durable store with the same semantics.
- No formal verification of the envelope format or the application glue. The
  underlying HPKE construction has its own security proofs.
- No side-channel or fault-injection review of this Python code or OpenSSL.
- No streaming; the whole message is buffered.
- The JSON/base64 envelope is large and not canonical across languages.
- HPKE base mode is sender-anonymous; authentication comes only from the
  ML-DSA signature.
- The security of ML-KEM and ML-DSA rests on the underlying lattice
  assumptions and on the OpenSSL implementation.

Before production use: replace the JSON envelope with a reviewed binary
format, move key management to an audited store, add a durable replay store,
and commission an independent security review.

## References

- RFC 9180, Hybrid Public Key Encryption: <https://www.rfc-editor.org/rfc/rfc9180>
- X-Wing: <https://eprint.iacr.org/2024/039>
- NIST FIPS 203, ML-KEM: <https://csrc.nist.gov/pubs/fips/203/final>
- NIST FIPS 204, ML-DSA: <https://csrc.nist.gov/pubs/fips/204/final>
- `cryptography` HPKE docs:
  <https://cryptography.io/en/latest/hazmat/primitives/hpke/>
- `cryptography` ML-KEM docs:
  <https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/>
- `cryptography` ML-DSA docs:
  <https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/>
