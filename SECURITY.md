# Security policy

## Status

This repository is a **reference implementation and proof of concept**. It has
not been audited, it is not production cryptography, and it must not be used to
protect real data.

## Reporting a vulnerability

Open a private security advisory on GitHub:
<https://github.com/hari2353/pqc-hybrid-poc/security/advisories/new>

Please do not open a public issue for a suspected vulnerability. Include the
affected version, a minimal reproducer, and the impact you believe it has.

Expect an acknowledgement within 7 days. This is a volunteer project, so no
paid bounty is offered.

## Scope

In scope:

- envelope parsing and canonicalization bugs;
- signature or context verification bypasses;
- key serialization errors that change key material;
- replay-cache logic errors;
- decryption failures that leak plaintext or key material.

Out of scope:

- the security of ML-KEM, ML-DSA, X25519, HKDF, or AES-GCM themselves;
- side-channel and fault attacks against the Python interpreter or OpenSSL;
- denial of service through resource exhaustion beyond the documented limits;
- the absence of features listed under "Limitations" in the README.

## Supported versions

Only the current `main` branch is supported. There are no backports.
