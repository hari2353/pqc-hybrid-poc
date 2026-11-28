# Proof audit: the 2026 factoring and discrete-log claims

This document records what was checked, how, and what remains unverified.
It is a structured reading audit plus one local machine-checked build. It is
**not** a line-by-line formal verification of the papers below.

## Bottom line

No public polynomial-time classical factoring algorithm exists. The 2026
results audited here are subexponential, conditional, or about a different
problem. The only formalization that could be built and checked locally proves
a different theorem (the Exponential Time Hypothesis), not factoring.

## Claims and findings

| Claim | Actual result | Status |
|---|---|---|
| Google: polynomial-time integer factorization | `L_N[1/3, 10^5]`, subexponential | Not polynomial |
| Google: deterministic factoring | `L_N[3/4]`, subexponential | Not polynomial |
| Google: discrete log in fixed characteristic | `(pn)^{o(log n)}`, not prime-field ECDLP | Different problem |
| IACR 2026/3020: deterministic subexponential DLP | Conditional on OpenAI Appendix D | Not unconditional |
| IACR abstract: "passed Lean verification" | Prove2Me mission says the proofs are not yet formalized | Contradicted |

### Google integer factorization

The paper gives a subexponential complexity `L_N[1/3, 10^5]`. That is an
improvement in the exponent constant, not a polynomial-time algorithm. A
polynomial-time algorithm would need `log N` in the exponent's place, not
`(log N)^{1/3}`.

### Google deterministic factoring

`L_N[3/4]` is also subexponential. Deterministic does not mean polynomial.

### Google fixed-characteristic discrete logarithm

The result is `(pn)^{o(log n)}` for fields of fixed characteristic. That is not
the prime-field elliptic-curve discrete log used by ECDSA, Ed25519, or X25519.
It does not break those systems.

### IACR ePrint 2026/3020

The paper claims a deterministic DLP algorithm in `2^{O(b/sqrt(log log b))}`
time and `2^{O(b/(log b)^{1/4})}` space. The theorem is conditional on
"OpenAI Appendix D", an external premise that is not proved in the paper.

The abstract says all theorems and lemmas "have passed the Lean verification"
on a public Prove2Me mission. The mission's own status text says the BTN
contraction interface (Theorem 2.2), the terminal-preserving partial
contraction (Theorem 4.3), and the DLP reduction chain (Sections 2-5) "has yet
to be formalized in Lean". The mission's goal is stated as
`theorem DetDLP.theorem_1_1_from_appendix_d (hOAI : OpenAIAppendixDPremise) : ... := by sorry`.
The `PROVED` badge therefore appears to cover the statement, not the proof.

Access limits: the IACR PDF returned Cloudflare `403`, the Prove2Me API
returned `401`, and the submission page is client-rendered. Only the abstract
page and the mission status text could be read.

### Anthropic ETH formalization (local build)

This is the one artifact that was actually built and checked here.

- Repository: `formal-math-eth`, 1,052 Lean files.
- `lake build`: succeeded, 9,768 jobs.
- `Challenge.lean` contains the only `sorry` declarations (2). It is the
  exercise file, not part of the proof.
- No `axiom` or `admit` in the proof files.
- `PrintAxioms` output:

  ```text
  'MainResults.ethIsFalse' depends on axioms: [propext, Classical.choice, Quot.sound]
  'MainResults.mainTheorem' depends on axioms: [propext, Classical.choice, Quot.sound]
  ```

  These are the three standard Lean axioms permitted by the project's
  `comparator.json`. There is no `sorryAx`.

**What this proves:** the Exponential Time Hypothesis formalization is
machine-checked and free of unproved gaps, modulo the standard axioms.

**What this does not prove:** it says nothing about factoring or discrete
logarithms. It is a different theorem.

## Not verified

- The Google papers were not formally verified, and their Lean formalizations
  are described as a future companion submission, so they could not be built.
- The IACR paper's Lean claim could not be reproduced: no public proof object
  was reachable.
- No human line-by-line review of the 54 pages of Google papers was done in
  this audit.
- None of the 2026 papers has completed peer review.

## Reproduce

```bash
# POC checks
python3 -m unittest discover -s tests -v
python3 benchmarks/bench.py

# Lean (requires elan; ~30-60 min on 18 cores)
cd formal-math-eth/eth
lake exe cache get
lake build
lake env lean scripts/PrintAxioms.lean
```

## References

- Google, integer factorization (2026), local PDF `google-integer_factorization.pdf`
- Google, deterministic factoring (2026), local PDF `google-deterministic_factoring_l34.pdf`
- Google, discrete logarithm (2026), local PDF `google-discrete_logarithm.pdf`
- IACR ePrint 2026/3020: <https://eprint.iacr.org/2026/3020>
- Anthropic `formal-math-eth`: <https://github.com/anthropics/formal-math-eth>
