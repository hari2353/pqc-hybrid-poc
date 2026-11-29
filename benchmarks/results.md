# Benchmark results

- Generated: 2026-11-28T17:42:14.294659+00:00
- Python: 3.15.2
- cryptography: 50.0.2
- Platform: macOS-27.2.1-arm64-arm-64bit-Mach-O
- Message: 25 bytes
- Iterations: 100
- Repeats: 3

Sizes are bytes. `Crypto total` is ciphertext + signature + signer public key. `Wire` is the actual envelope for the POC and raw concatenation for the other rows. Timings are local and include Python overhead. Absolute times are machine-specific; the `vs P-256` ratios are the portable comparison. `±` is the half-range of the per-repeat medians.

| Scheme | Security | Recipient pk | Recipient sk | Ciphertext | Signature | Signer pk | Crypto total | Wire |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| POC v2: X-Wing + ML-DSA-65 (JSON) | 128-bit classical / NIST-3 PQ | 1216 | 96 | 1161 | 3309 | 1952 | 6422 | 8707 |
| POC v3: X-Wing + ML-DSA-65 (binary) | 128-bit classical / NIST-3 PQ | 1216 | 96 | 1161 | 3309 | 1952 | 6422 | 6472 |
| HPKE X-Wing + ML-DSA-65 | 128-bit classical / NIST-3 PQ | 1216 | 96 | 1161 | 3309 | 1952 | 6422 | 6422 |
| HPKE X25519 + ML-DSA-65 | 128-bit classical KEM / NIST-3 PQ auth | 32 | 32 | 73 | 3309 | 1952 | 5334 | 5334 |
| HPKE ML-KEM-768 + ML-DSA-65 | NIST-3 PQ KEM + auth | 1184 | 64 | 1129 | 3309 | 1952 | 6390 | 6390 |
| HPKE X-Wing + Ed25519 | 128-bit classical auth / NIST-3 PQ KEM | 1216 | 96 | 1161 | 64 | 32 | 1257 | 1257 |
| RSA-2048 OAEP + RSA-PSS | ~112-bit classical, not PQ | 294 | 1216 | 309 | 256 | 294 | 859 | 859 |
| P-256 ECIES + ECDSA | 128-bit classical, not PQ | 65 | 138 | 118 | 72 | 65 | 255 | 255 |
| HPKE ML-KEM-1024/P-384 + ML-DSA-87 | 192-bit classical / NIST-5 PQ | 1665 | 249 | 1706 | 4627 | 2592 | 8925 | 8925 |

| Scheme | Seal median | Open median | Seal vs P-256 | Open vs P-256 | Seal ops/s | Open ops/s | Sign median | Verify median |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| POC v2: X-Wing + ML-DSA-65 (JSON) | 0.382 ± 0.030 ms | 0.129 ± 0.001 ms | 7.78x | 2.12x | 2,151 | 7,468 | 0.248 ± 0.022 ms | 0.065 ms |
| POC v3: X-Wing + ML-DSA-65 (binary) | 0.367 ± 0.029 ms | 0.117 ± 0.000 ms | 7.48x | 1.92x | 2,202 | 8,361 | 0.290 ± 0.056 ms | 0.065 ± 0.000 ms |
| HPKE X-Wing + ML-DSA-65 | 0.308 ± 0.055 ms | 0.099 ± 0.000 ms | 6.27x | 1.63x | 2,577 | 9,872 | 0.241 ± 0.040 ms | 0.065 ± 0.000 ms |
| HPKE X25519 + ML-DSA-65 | 0.325 ± 0.022 ms | 0.086 ± 0.000 ms | 6.61x | 1.42x | 2,528 | 11,350 | 0.242 ± 0.028 ms | 0.065 ± 0.000 ms |
| HPKE ML-KEM-768 + ML-DSA-65 | 0.320 ± 0.023 ms | 0.083 ± 0.000 ms | 6.52x | 1.37x | 2,529 | 11,781 | 0.289 ± 0.019 ms | 0.065 ± 0.000 ms |
| HPKE X-Wing + Ed25519 | 0.055 ± 0.000 ms | 0.065 ± 0.000 ms | 1.12x | 1.08x | 17,913 | 14,913 | 0.013 ± 0.000 ms | 0.032 ± 0.000 ms |
| RSA-2048 OAEP + RSA-PSS | 0.304 ± 0.003 ms | 0.300 ± 0.001 ms | 6.20x | 4.93x | 3,192 | 3,228 | 0.291 ± 0.000 ms | 0.011 ± 0.000 ms |
| P-256 ECIES + ECDSA | 0.049 ± 0.000 ms | 0.061 ± 0.000 ms | 1.00x | 1.00x | 19,720 | 16,043 | 0.011 ± 0.000 ms | 0.030 ± 0.000 ms |
| HPKE ML-KEM-1024/P-384 + ML-DSA-87 | 0.539 ± 0.024 ms | 0.252 ± 0.000 ms | 10.97x | 4.14x | 1,640 | 3,899 | 0.341 ± 0.002 ms | 0.103 ± 0.000 ms |
