# Proof audit: 2026 factoring, discrete-log, and ETH claims

This document records what was checked, how, and what remains unverified. It is
a structured reading audit, one local Lean build, and several NIST known-answer
test runs. It is **not** a referee-level check of every identity in the papers,
**not** peer review, and **not** a security audit.

## Bottom line

No audited paper gives a practical break of deployed cryptography. The three
Google papers prove subexponential bounds, not polynomial-time algorithms, and
their constants and thresholds are far outside real key sizes. The IACR paper
claims a `p^{o(1)}` prime-field DLP algorithm, but only conditionally on an
external OpenAI construction. Its public Lean mission marks the conditional
goal `PROVED`, but the mission's own status text says the paper's intermediate
theorems and reduction chain are not formalized, and the accepted proof source
is not public. The one proof artifact that was machine-checked locally is
Anthropic's Lean formalization of the **negation** of the Exponential Time
Hypothesis (ETH is false) plus a counting-SAT upper bound. It is not a factoring
or discrete-log result.

## Claims and findings

| Claim | Actual result | Status |
|---|---|---|
| Google: polynomial-time integer factorization | `L_N[1/3, 10^5]` expected, unconditional Las Vegas | Subexponential, not polynomial |
| Google: deterministic factoring | `O(exp(3(ln N)^{3/4})) = L_N[3/4, o(1)]` | Subexponential; contribution is determinism, not speed |
| Google: discrete log in fixed characteristic | `(pn)^{o(log n)}` expected | Small/fixed characteristic only; not prime-field ECDLP |
| IACR 2026/3020: deterministic `p^{o(1)}` DLP | Conditional on OpenAI Appendix D | Not unconditional; not independently verified |
| IACR abstract: "passed Lean verification" | Conditional goal marked `PROVED`; mission text says the paper's chain is not formalized; proof source not public | Partly confirmed, not the paper's full claim |
| Anthropic ETH formalization | `ETHIsFalse` plus a counting-SAT `MainTheorem` | Machine-checked locally; not factoring or DLP |

## Method and limits

All three Google PDFs were extracted to text (54, 59, and 36 pages). Their
section structure and theorem/lemma inventory were mapped, the main theorem
proofs and the load-bearing analytic lemmas were read closely, and key formulas
were checked on rendered PDF pages to avoid text-extraction artifacts. The Lean
project was built and its axioms printed. NIST ACVP vectors were run against the
installed backend, an OpenSSL 3.6.5 CLI, and liboqs.

This is not a line-by-line check of all 149 pages. I did not verify every
character-sum estimate, every algebraic identity, or every Galois-group
computation. No referee report was written, and none of the papers has
completed peer review.

**Targeted algebraic checks.** The audit did check the arithmetic that drives
the practical conclusions: the `L_N` constants and the `N_alg = 2^{10000}`
threshold; the `ln N = 15^4 = 50,625` crossover for the deterministic factoring
bound; the `ln ln ln n` denominator in the DLP exponent (not
`(ln ln ln n)^2`); and the `b/sqrt(log log b) = o(b)` exponent in the IACR
bound. It did not re-derive the character sums, the descent-tree estimates, the
Galois-group computations, or the tensor-contraction proof.

## Common findings

All three Google papers carry the same footnote:

> This paper was entirely obtained by Cogentic, an agentic framework for
> mathematical discovery, using Gemini 4 as the base model. There was no human
> interaction other than the initial prompt for Cogentic to generate a full
> proof.

That is not disqualifying, but it raises the burden of independent checking.
The papers are written in a detailed theorem-proof style with explicit
constants and effective thresholds, which makes them auditable in principle.
But "effective" means computable, not computed. The thresholds are enormous and
the asymptotic constants dominate at every real key size. No public Lean
formalization was found for any of the Google papers.

## Google: unconditional integer factorization

**Claim.** Theorem 1.1: an unconditional, zero-error Las Vegas uniform
probabilistic multitape Turing machine factors every `N >= 2` in worst-case
expected time `L_N[1/3, 10^5]` and worst-case deterministic workspace
`L_N[1/3, 40]`. Every prime factor is certified by AKS and the product is
checked directly. All constants and thresholds are claimed effective, and no
unproven hypotheses are used.

**Proof map.**

- Section 1: main result, proof overview, parameter summary.
- Section 2: computational model, standard primitives, lattice/algebraic/
  analytic tools, and a non-circular parameter schedule. Definition 2.7 fixes
  `N_alg = 2^{10000}` and computes every parameter deterministically from `N`.
- Section 3: Siegel-free short-interval hybrid smoothness and lattice geometry.
  Lemma 3.5 is the unconditional short-interval arithmetic-progression
  asymptotic for the hybrid smooth weight; Lemma 3.6 is the special-q
  lattice-box counting.
- Section 4: discrete Laplace polynomial coupling, concentration, and path
  counting (Lemmas 4.2, 4.3, 4.6).
- Section 5: descent, relation collection, linear algebra, and the square-root
  step (Lemmas 5.1-5.3).
- Section 6: the complete machine (Definition 6.1) and the proof of Theorem 1.1
  in four steps: correctness/termination, workspace, outer-phase success
  probability, and expected runtime.
- Appendix A: proofs of Propositions 2.2-2.5.

**Proof logic.** `Factor(N)` trial-divides for `N <= 2^{10000}`. Above that it
strips powers of two, recursively splits odd composite non-perfect-powers with
`SingleSplit`, and certifies primes with AKS. `SingleSplit` runs a randomized
outer phase interleaved step-for-step with deterministic trial division. The
phase uses a smoothness weight, a truncated discrete Laplace sampler, a descent
tree, and Gaussian elimination over `F_2`; the square root is certified by
Stark-Chebotarev and deterministic 3-adic Newton-Hensel. Each outer phase
splits `N` with probability greater than `1/3`, so the expected number of
phases is at most three.

**Arithmetic checks.**

- The per-phase success probability combines `3/4`, `98/100`, `99/100`, and
  `1/2`: `0.75 * 0.98 * 0.99 * 0.5 = 0.3638 > 1/3`. The "at most three expected
  phases" step is consistent.
- The time contributions in Step 4 are `L[1/3, 37]`, `L[1/3, 103.72]`,
  `L[1/3, 71.60]`, and `L[1/3, 55]`; multiplying by the interleaving factor and
  the expected phase count gives `L[1/3, 103.75] <= L[1/3, 104] <= L[1/3, 105]`.
  The workspace chain is `37.4 <= 38 <= 40`. Both are internally consistent.
- Compared with Lenstra-Pomerance `L_N[1/2, 1]`, the new bound is better only
  when `10^5 x^{1/3}(ln x)^{2/3} < x^{1/2}` with `x = ln N`. This solves to
  `x ~ 5.7 * 10^37`, i.e. `N ~ exp(5.7 * 10^37)`. That is astronomically beyond
  any real input.
- Compared with the heuristic GNFS bound `L_N[1/3, (64/9)^{1/3} ~ 1.923]`, the
  exponent is the same but the constant is about 52,000 times larger. GNFS is
  faster at every feasible size, so there is no practical crossover.
- The algorithm only enters the subexponential path above `N_alg = 2^{10000}`
  (about 3,010 decimal digits), and the proof's effective threshold `N0` is
  larger still. Below that it uses trial division. RSA-2048 is about `2^2048`,
  far below the threshold. The theorem is technically true because the
  constant absorbs the finite range, but at deployed sizes the algorithm is
  trial division, not the new method.

**Load-bearing steps not verified.** Lemma 3.5 is the replacement for the
smoothness heuristic and the central analytic claim. Its proof uses a hybrid
large sieve, a Brun sieve, and a Siegel-zero-free treatment of exceptional
characters. I did not verify the character-sum decomposition, the uniformity in
short intervals, or the handling of the exceptional conductor sets. The descent
tree estimates (Lemmas 4.2, 4.3, 4.6) and the square-root certification
(Lemma 5.2) were read as statements, not checked line by line.

**Practical impact.** None at current key sizes. This is a rigorous asymptotic
existence result, not an implementation, and it does not break RSA or any
deployed system.

## Google: deterministic factoring

**Claim.** Theorem 1.1: an explicit, parameter-free, purely deterministic,
unconditional algorithm factors every composite `N >= 4` in worst-case
bit-operation cost `O(exp(3(ln N)^{3/4})) = L_N[3/4, o(1)]`. The two supporting
theorems are Theorem 1.2 (deterministic subexponential order splitting and
prime quadratic nonresidues) and Theorem 1.3 (deterministic subexponential
`(p-1)`-exponent annihilation).

**Proof map.** The monograph has two independent parts.

- Part I, Sections 2-6: quadratic and biquadratic fields, Minkowski bounds,
  deterministic fixed-point arithmetic, Miller order testing, deterministic
  unit and principal-ideal enumeration, cocycle-free ideal-character extension,
  a uniform quadratic-field Burgess bound, and the proof of Theorem 1.2.
- Part II, Sections 7-11: preconditioned base-`m` polynomial pairs, a computable
  parameter schedule, a Gevrey-3/2 Mellin cutoff, unconditional squarefree
  smoothness equidistribution, centered Gram concentration, subgroup-index
  saturation, and the proofs of Theorems 1.3 and 1.1.

**Proof logic.** `Afactor(N)` handles even `N` and perfect powers directly. It
runs `Aexp(N)`, which either returns a divisor or an even `M` with `(p-1) | M`
for every prime `p | N` and `ln M <= exp((ln N)^{0.65})`. It then runs
`Asplit(N, M)`, which returns a verified nontrivial divisor. Both subroutines
are deterministic, parameter-free, and unconditional.

**Arithmetic checks.**

- `exp(3(ln N)^{3/4})` is `L_N[3/4, o(1)]`: the definition of `L_N[3/4, c]`
  includes `(ln ln N)^{1/4}`, and `c(N) = 3/(ln ln N)^{1/4} -> 0` absorbs it.
  The synthesis is consistent: Step 3 is `exp(3(ln N)^{3/4})`, Step 4 is
  `exp(o((ln N)^{3/4}))`, and the total is `exp(3(ln N)^{3/4})`.
- Compared with the previous deterministic best `N^{1/5+o(1)}`, the crossover
  is `3 x^{3/4} = 0.2 x` with `x = ln N`, i.e. `x^{1/4} = 15`, `x = 50,625`,
  `N ~ exp(50,625) ~ 10^{21,987}`. At real sizes the older `N^{1/5}` algorithm
  is far faster.
- Compared with the randomized `L_N[1/2, 1+o(1)]` bound, the deterministic
  bound is asymptotically worse: `3 x^{3/4} > x^{1/2}(ln x)^{1/2}` for all
  relevant `x`. The contribution is determinism, not speed.
- Compared with GNFS `L_N[1/3, 1.923]`, the exponent `3/4` is worse, so there
  is no practical speedup.

**Load-bearing steps not verified.** The uniform quadratic-field Burgess bound
(Section 6), the squarefree smoothness equidistribution (Section 9), and the
centered Gram concentration/spectral positivity argument (Section 10) are the
analytic engines. I read their statements and the final synthesis, not every
estimate. The paper is self-contained in the body and has no appendix.

**Practical impact.** None at current key sizes. Determinism is a theoretical
property; the constant is not computed and the crossover is astronomical.

## Google: discrete logarithms in fixed characteristic

**Claim.** Theorem 1.2: an unconditional, classical, zero-error Las Vegas
algorithm solves DLP in `F_{p^n}^*` for every prime `p >= 2` and `n >= 1`. For
fixed `p` as `n -> infinity`, the expected time is

```text
exp((2 + o(1)) (ln n)^2 / ln ln ln n) = (pn)^{o(log n)}.
```

It also covers growing characteristic when `ln p / ln ln n -> 0`. The algorithm
does not factor `p^n - 1`; it strips only primes of size `n^{O(1)}` and never
factors the remaining cofactor. It relies on no unproven hypotheses.

**Proof map.**

- Section 1: main result, the monodromy barrier, and the sparse linearized
  descent architecture.
- Section 2: groups, curves, valuations, computational primitives, and external
  arithmetic-geometry theorems.
- Section 3: sparse linearized pencils and the group `AGL_N(F_{q0})`.
- Section 4: elliptic presentations, the parallelogram law, the sparse
  Frobenius space, Hasse derivatives, and the group `SNR`.
- Section 5: simultaneous splitting and one-step elimination.
- Section 6.1: factor base, `B`-adic descent, and factoring-free linear algebra.
  Section 6.2: the algorithm `SuperQuasiPolyDLP`. Section 6.3: proof of
  Theorem 1.2.
- Appendix A: proof of Lemma 2.1.

**Proof logic.** The proof replaces the usual `PGL_2` degree-halving Frobenius
polynomials with sparse `F_{q0}`-affine linearized Frobenius pencils over a
slowly growing intermediate field `F_{q0} = F_{p^s}`. On an ordinary elliptic
presentation of an auxiliary extension, each descent step reduces divisor
degrees by an unbounded factor `B ~ (ln ln n)/(s ln p)`. The monodromy group is
`AGL_N(F_{q0}) x S_{N_R}`; Hasse-Weil controls the splitting probability; the
entire base divisor set is the factor base, with no exceptional traps. Linear
algebra is done without factoring the group order.

**Arithmetic checks.**

- The paper's parameter table gives `B ~ (ln ln n)/(ln ln ln n)^2` and
  `ln B <= (1+o(1)) ln ln ln n`. The explicit bound's exponent is therefore
  `2(ln n)^2/ln ln ln n`, which is `o((ln n)^2)`. For fixed `p`,
  `ln(pn) = (1+o(1)) ln n`, so `exp(o((ln n)^2)) = (pn)^{o(log n)}`. The
  arithmetic is consistent.
- I initially suspected a missing square in the denominator because the text
  extraction showed `(ln ln ln n)^2`. The rendered page shows `ln ln ln n`
  (no square). This is a text-extraction artifact, not an error in the paper.
- Scope check: the theorem is asymptotic in `n` with `p` fixed or very small.
  It does not cover elliptic-curve DLP at all. The case `n = 1` is `F_p^*`,
  not an elliptic curve; ECDSA, Ed25519, and X25519 use prime-field elliptic
  curves, a different group. The paper also says nothing about factoring or
  lattices.
- There is no implementation, no concrete timing, and no computed constant.
  The `o(1)` hides the practical cost.

**Load-bearing steps not verified.** The monodromy computation in Sections 3-4
and the simultaneous splitting/one-step elimination in Section 5 are the core
geometric claims. A referee must check the Galois-group identification and the
Hasse-Weil splitting probability. I read the statements and the proof's
arithmetic, not every lemma.

**Practical impact.** None for deployed ECDLP-based systems. This is a
small-characteristic result.

## IACR ePrint 2026/3020

**Claim.** Shuchang Liu, Bingsheng Zhang, and Kui Ren. The abstract claims a
uniform deterministic multitape Turing machine that solves DLP on prime-order
elliptic curves over `F_p` (`p > 3`) and in `F_p^*` in worst-case time
`2^{O(b/sqrt(log log b))} = p^{o(1)}` and space `2^{O(b/(log b)^{1/4})}`, where
`b = ceil(log2 p)`. It uses zero random bits and no GRH or smoothness
heuristics.

**The catch.** The theorem is explicitly conditional on "the Cauchy-Hermite
Boolean tensor contraction construction of OpenAI (October 2026)". That
construction is not proved in the paper. The abstract says "assuming" it, so
the result is conditional, not unconditional. If the premise is correct, this
would break prime-field ECDLP; if not, it proves nothing about deployed ECC.

**Lean claim.** The abstract says all theorems and lemmas "have passed the Lean
verification" on the public Prove2Me mission. The mission page now marks the
top-level goal `DetDLP.theorem_1_1_from_appendix_d` as `PROVED`, with one
`ACCEPTED` and one `ERROR` submission on 2026-11-25, and says "No open leaves."
That is evidence for the top-level statement, not for the paper's full claim.
The goal statement itself carries `(hOAI : OpenAIAppendixDPremise)`, so it is
conditional on the OpenAI construction. The mission's own "Formalization
status" text says the polynomial-ring BTN contraction interface (Theorem 2.2),
the terminal-preserving partial contraction (Theorem 4.3), and the deterministic
DLP reduction chain (Sections 2-5) "has yet to be formalized in Lean"; only the
ETH refutation has an independent Lean formalization. The mission's
"Formalization scope" also says the goal is "stated unconditionally", which
contradicts the `hOAI` binder. The accepted submission's Lean source is not
public: the Prove2Me API returns `401` without a bearer token, so `sorry` and
axiom use in the accepted proof could not be checked. The paper's "all
theorems/lemmas" claim is therefore not established.

**Premise check.** The OpenAI Appendix D cited by the paper is public in the
OpenAI `math` repository: `paper.pdf`, Appendix D, Theorem D.1 (Boolean tensor
contraction). It is a preprint theorem, not peer-reviewed, and the IACR paper
does not prove it. The IACR result is conditional on that preprint.

**Access limits.** The IACR PDF returned Cloudflare `403`; only the abstract
page and the mission page could be read. The paper was revised on 2026-11-28,
four days after submission, so it is very fresh.

**Practical impact.** Potentially catastrophic if the premise and the proof are
correct, because it targets prime-field ECDLP. Currently unverified. Do not act
on it and do not claim ECC is broken. For the POC, the X25519 component would
lose its classical hedge under this claim, but ML-KEM-768 and ML-DSA-65 would
remain.

## Anthropic ETH formalization (local build)

This is the one artifact that was actually built and checked here.

**Repository.** `formal-math-eth`, 1,052 Lean files. The `eth/` project is a
Palomar-style submission with `Challenge.lean`, `Solution.lean`,
`comparator.json`, and a paper. The README states the claim as: one
deterministic Turing machine counts the satisfying assignments of every k-CNF
with `m >= 2` clauses on `n >= 4` variables, each of which occurs, in
`2^{O(min{k^2 n log log n/sqrt(log n), km/sqrt(log m)})}` steps, "which refutes
the Exponential Time Hypothesis".

**What the Lean statements say.**

- `MainResults.ETH` is `0 < s 3`, where `s 3` is the infimum of the exponents
  `delta` for which a deterministic machine decides 3-SAT on `n` variables in
  time `O(2^{delta n})`.
- `MainResults.ETHIsFalse` is `not ETH`, i.e. `s 3 = 0`.
- `MainResults.MainTheorem` is the counting-SAT upper bound: one machine and
  one constant `C`, chosen before `k` and the formula, such that for every
  `k >= 1`, `n >= 4`, and k-CNF `phi` with every variable occurring and `m >= 2`
  clauses, the machine outputs the number of satisfying assignments within
  `2^{C * min{km/sqrt(log m), k^2 n log log n/sqrt(log n)}}` steps.

**What was checked.**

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
- `Solution.lean` proves both theorems. `ethIsFalse` is derived from
  `mainTheorem` by `Wrap.countingBoundImpliesFailureOfETH` and
  `NamesInOrder.generalFormFollowsAsPropositions`. The derivation includes a
  simulation to a 3-SAT decider, not just a comment.

**What this proves.** Within Lean's logic, Mathlib, and the three standard
axioms, the counting-SAT theorem and the negation of ETH (in the formalized
multi-stack Turing-machine model) are machine-checked. If Lean and Mathlib are
sound and the standard axioms are accepted, this is a proof that ETH is false
in that model.

**What this does not prove.** It says nothing about factoring or discrete
logarithms. It is not a cryptanalytic algorithm. The paper is not peer-reviewed,
and the formalization is a proof of the paper's statements, not an independent
validation of the paper's mathematics beyond Lean's kernel. The paper's
interpretation for RAM algorithms relies on simulation arguments; the Lean
development includes a simulation to a 3-SAT decider, but the paper's broader
claims still need expert review.

**Correction.** An earlier version of this audit said the formalization "proves
the Exponential Time Hypothesis". That was wrong. It proves `ETHIsFalse` ("ETH
is false") and the counting-SAT `MainTheorem`. The direction matters: the
result is the negation of ETH, not ETH itself.

## Implementation check (not a proof audit)

The POC's backend is `cryptography` 50.0.2, which wraps `OpenSSL 4.0.3
29 Sep 2026` through `cryptography.hazmat.bindings._rust.openssl`. OpenSSL 4.0
added ML-KEM to the default and FIPS providers and ML-DSA derived from
BoringSSL code. No explicit constant-time claim for these algorithms was found
in the changelog.

`audit/kat.py` downloads the NIST ACVP vectors and checks the installed
library:

```text
ML-KEM-768 keyGen:        25 passed, 0 failed
ML-DSA-65 pure sigVer:    15 passed, 0 failed
```

The installed Python API imports ML-KEM and ML-DSA private keys from seeds only,
so the expanded-key decapsulation and signature-generation vectors cannot run
through it. `audit/kat_expanded.py` runs them through the system OpenSSL 3.6.5
CLI:

```text
ML-KEM-768 decap:        35 passed, 0 failed
ML-DSA-65 pure sigGen:    9 passed, 0 failed, 6 skipped (NUL context)
```

The six skipped sigGen contexts contain a NUL byte, which cannot pass through
argv. All 15 sigGen signatures verify with the installed
`MLDSA65PublicKey.verify` path (the same path exercised by `audit/kat.py`); a
separate NUL-safe C helper matched all 15 exact signatures, but that helper is
not part of the repo. An independent liboqs 1.0.0 run (`pip install pqcrypto`, not a
repo dependency) also passed 35/35 ML-KEM-768 decapsulations. The CLI is
OpenSSL 3.6.5, not the 4.0.3 backend used by `cryptography`; the keyGen and
sigVer vectors are the ones that ran against the POC backend.

`audit/timing.py` is a timing smoke test, not a side-channel audit. At 5,000
interleaved samples it found no gross difference for ML-KEM-768 decap (ratio
1.00), ML-DSA-65 sign (1.00), or the full POC open path (1.00). AES-256-GCM
open with an invalid tag was consistently sub-microsecond slower (about
0.1-0.3 us, ratio 1.25-1.75 across runs), consistent with Python exception
handling; the absolute difference is below 1 us. No cache, power, EM, fault, or
remote-timing analysis was done.

This validates correctness against NIST vectors and checks for gross timing
differences. It does not validate side-channel resistance, fault resistance,
FIPS certification, or the POC's protocol logic.

## Practical crossover summary

| Result | Applies to | Crossover / threshold | Effect on deployed crypto |
|---|---|---|---|
| Google factoring | general `N` | `ln N ~ 5.7 * 10^37` vs Lenstra-Pomerance; `N_alg = 2^{10000}` | None |
| Google deterministic factoring | general `N` | `ln N ~ 50,625` vs `N^{1/5}` | None |
| Google DLP | `F_{p^n}`, fixed/small `p` | `n -> infinity`; no implementation | None for prime-field ECC |
| IACR 2026/3020 | prime-field ECDLP and `F_p^*` | Conditional on OpenAI Appendix D | Potentially catastrophic if true; unverified |
| Anthropic ETH | 3-SAT counting | Formal theorem | No direct cryptanalytic effect |

## Verification boundary

**Checked or measured here.**

- The Lean build of `formal-math-eth`, including `ETHIsFalse` and
  `MainTheorem`, with only the three standard axioms and no `sorryAx`.
- NIST ACVP ML-KEM-768 keyGen and ML-DSA-65 pure sigVer vectors against the
  installed OpenSSL 4.0.3 backend.
- NIST ACVP ML-KEM-768 decap (35/35) and ML-DSA-65 pure sigGen (9/9, 6 NUL
  contexts skipped) through the OpenSSL 3.6.5 CLI; 35/35 decap through liboqs.
- The POC's 36 unit tests, `ruff`, `mypy --strict`, demo, and benchmarks.
- A timing smoke test (not a side-channel audit).

**Read but not machine-checked.**

- The main theorems and proof maps of the three Google papers.
- The load-bearing analytic and geometric lemmas named above.
- The IACR abstract and mission page; the accepted Lean proof source is not
  public.
- OpenAI Appendix D, Theorem D.1, the premise of the IACR paper.

**Not done.**

- No referee-level check of every algebraic identity in the 149 pages of Google
  papers.
- No Google Lean formalization was available to build. The IACR goal is marked
  `PROVED` on the public mission, but the paper's intermediate theorems and
  reduction chain are not formalized, and the proof source could not be checked.
- No peer review of any 2026 paper.
- No full side-channel, fault-injection, or production security audit of the
  POC or OpenSSL. The timing test is a smoke test only.
- No claim of "full line-by-line verification".

## Reproduce

```bash
# POC checks
python3 -m unittest discover -s tests -v
python3 -m pqc_hybrid_poc
python3 benchmarks/bench.py --iterations 100 --repeat 3

# NIST ACVP known-answer tests (downloads vectors on first run)
python3 audit/kat.py
python3 audit/kat_expanded.py   # needs OpenSSL 3.6+ with ML-KEM/ML-DSA
python3 audit/timing.py         # timing smoke test, not a side-channel audit

# Lean (requires elan; ~30-60 min on 18 cores)
cd formal-math-eth/eth
lake exe cache get
lake build
lake env lean scripts/PrintAxioms.lean
```

## References

- Google, unconditional integer factorization (2026), local PDF
  `google-integer_factorization.pdf`, 54 pages.
- Google, unconditional deterministic subexponential factoring (2026), local
  PDF `google-deterministic_factoring_l34.pdf`, 59 pages.
- Google, discrete logarithms in fixed characteristic (2026), local PDF
  `google-discrete_logarithm.pdf`, 36 pages.
- IACR ePrint 2026/3020: <https://eprint.iacr.org/2026/3020>
- Prove2Me mission: <https://prove2.me/missions/A_Deterministic_Subexponential-time_Algorithm_for_the_Discrete_Logarithm_Problem>
- Anthropic `formal-math-eth`: <https://github.com/anthropics/formal-math-eth>
- NIST ACVP-Server vectors: <https://github.com/usnistgov/ACVP-Server>
- OpenSSL 4.0.3 changelog: <https://github.com/openssl/openssl/blob/master/CHANGES.md>
