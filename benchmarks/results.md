# Benchmark results

- Generated: 2026-11-28T17:27:09.890598+00:00
- Python: 3.15.2
- cryptography: 50.0.2
- Platform: macOS-27.2.1-arm64-arm-64bit-Mach-O
- Message: 25 bytes
- Iterations: 100

Sizes are bytes. `Crypto total` is ciphertext + signature + signer public key. `Wire` is the actual envelope for the POC and raw concatenation for the other rows. Timings are local and include Python overhead; use them for relative comparison only.

| Scheme | Security | Recipient pk | Recipient sk | Ciphertext | Signature | Signer pk | Crypto total | Wire |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| POC v2: X-Wing + ML-DSA-65 | 128-bit classical / NIST-3 PQ | 1216 | 96 | 1161 | 3309 | 1952 | 6422 | 8707 |
| HPKE X-Wing + ML-DSA-65 | 128-bit classical / NIST-3 PQ | 1216 | 96 | 1161 | 3309 | 1952 | 6422 | 6422 |
| HPKE X25519 + ML-DSA-65 | 128-bit classical KEM / NIST-3 PQ auth | 32 | 32 | 73 | 3309 | 1952 | 5334 | 5334 |
| HPKE ML-KEM-768 + ML-DSA-65 | NIST-3 PQ KEM + auth | 1184 | 64 | 1129 | 3309 | 1952 | 6390 | 6390 |
| HPKE X-Wing + Ed25519 | 128-bit classical auth / NIST-3 PQ KEM | 1216 | 96 | 1161 | 64 | 32 | 1257 | 1257 |
| RSA-2048 OAEP + RSA-PSS | ~112-bit classical, not PQ | 294 | 1217 | 309 | 256 | 294 | 859 | 859 |
| P-256 ECIES + ECDSA | 128-bit classical, not PQ | 65 | 138 | 118 | 72 | 65 | 255 | 255 |
| HPKE ML-KEM-1024/P-384 + ML-DSA-87 | 192-bit classical / NIST-5 PQ | 1665 | 249 | 1706 | 4627 | 2592 | 8925 | 8925 |

| Scheme | Seal median | Seal p95 | Open median | Open p95 | Seal ops/s | Open ops/s | Sign median | Verify median |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| POC v2: X-Wing + ML-DSA-65 | 0.339 ms | 0.931 ms | 0.137 ms | 0.151 ms | 2,387 | 7,136 | 0.283 ms | 0.070 ms |
| HPKE X-Wing + ML-DSA-65 | 0.421 ms | 1.139 ms | 0.107 ms | 0.111 ms | 2,000 | 9,296 | 0.313 ms | 0.070 ms |
| HPKE X25519 + ML-DSA-65 | 0.304 ms | 0.946 ms | 0.092 ms | 0.098 ms | 2,562 | 10,722 | 0.253 ms | 0.070 ms |
| HPKE ML-KEM-768 + ML-DSA-65 | 0.333 ms | 0.881 ms | 0.088 ms | 0.096 ms | 2,363 | 11,197 | 0.254 ms | 0.070 ms |
| HPKE X-Wing + Ed25519 | 0.058 ms | 0.062 ms | 0.070 ms | 0.077 ms | 16,935 | 14,035 | 0.014 ms | 0.034 ms |
| RSA-2048 OAEP + RSA-PSS | 0.324 ms | 0.352 ms | 0.322 ms | 0.347 ms | 3,017 | 3,041 | 0.309 ms | 0.011 ms |
| P-256 ECIES + ECDSA | 0.052 ms | 0.055 ms | 0.065 ms | 0.066 ms | 19,039 | 15,351 | 0.012 ms | 0.032 ms |
| HPKE ML-KEM-1024/P-384 + ML-DSA-87 | 0.575 ms | 1.198 ms | 0.269 ms | 0.285 ms | 1,542 | 3,679 | 0.366 ms | 0.109 ms |
