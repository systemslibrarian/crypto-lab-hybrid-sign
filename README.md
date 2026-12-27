# crypto-lab-hybrid-sign

## What It Is

Browser-based PQ/T Composite Signature demo implementing the Ed25519 + ML-DSA-65 hybrid with IETF LAMPS `draft-ietf-lamps-pq-composite-sigs-16` (April 2026) as its construction baseline. Combines a classical Ed25519 signature with a post-quantum ML-DSA-65 signature such that **both must verify** for the composite to be valid. Uses `@noble/curves` for Ed25519 and `@noble/post-quantum` for ML-DSA-65. Demonstrates, by running them, the two break scenarios the scheme defends against: catastrophic ML-DSA cryptanalysis (classical) and quantum computer compromise of Ed25519. Fault tolerance controls errors. The quantum scenario assumes Q-Day for Ed25519, when a machine also has the capacity and speed to forge signatures for real keys. Shows the residual risk of simultaneous double breaks honestly — composites provide defense in depth, not invincibility.

A composite signature combines an Ed25519 signature (classical, 128-bit security) with an ML-DSA-65 signature (post-quantum, claimed NIST security strength category 3 under FIPS 204, which gives no single bit figure). Both must verify for the composite to be accepted. Forging a **new message** requires defeating both component signatures (assuming the message prehash remains collision resistant).

The demo opens with a plain-language hook (a composite signature is two signatures stapled together — one today's-crypto, one post-quantum and believed secure against known quantum algorithms — trusted only if **both** check out) and a live **two-lock AND-gate diagram**: message M feeds a classical Ed25519 lock and a post-quantum ML-DSA-65 lock, both feeding an AND gate whose ACCEPT/REJECT output lights green/red in real time as you Verify, tamper, or run a break scenario. The `M′` construction is glossed term-by-term (Prefix, Label, ctx, pre-hash), the 3,373-byte blob is drawn as two labelled halves whose bytes flip in place when a half is tampered, and a "why Shor breaks one but not the other" aside explains the quantum asymmetry (discrete log vs module lattices) that is the whole reason for the pairing.

Key sizes: private 4,064 bytes expanded (64 bytes in RFC 10073's seed form) · public 1,984 bytes · signature 3,373 bytes  
Algorithm identifier: `COMPSIG-MLDSA65-Ed25519-SHA512`  
TLS 1.3 proposal: `mldsa65_ed25519_sha512 (TBD7; no assigned codepoint)`

**X.509 and CMS standards status — reviewed 10 November 2026:** Composite ML-DSA is published in two separate documents, and one does not cover the other: [RFC 10073](https://www.rfc-editor.org/info/rfc10073/) (November 2026, Proposed Standard) specifies it for X.509, and the separate [RFC 10082](https://www.rfc-editor.org/info/rfc10082/) (November 2026) specifies it for CMS. This demo retains its older draft-16 construction; it has not been verified for RFC 10073 conformance, has not been verified for RFC 10082 conformance, and implements no X.509 encoding and no CMS encoding. Neither RFC publication assigns a TLS SignatureScheme value.

**TLS standards status — checked 24 October 2026:** This executable lab remains pinned to the older LAMPS draft-16 construction. The separate TLS working-group Internet-Draft [draft-ietf-tls-composite-mldsa-00](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/00/) is dated 20 October 2026 and was last updated 23 October. It proposes `mldsa65_ed25519_sha512` with placeholder `TBD7`; the [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme) has not assigned it a value. The TLS draft is an active working-group Internet-Draft, not a final standard. It references LAMPS draft-19, so this lab does not claim conformance to that newer construction revision.

**Security-strength, SUF-CMA citation and deployment wording — reviewed 15 November 2026:** [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf) §4 says ML-DSA-65 "is claimed to be in category 3" and that "security strength is not described by a single number, such as '128 bits of security'"; this lab previously described ML-DSA-65 as "~192-bit security", a figure FIPS 204 does not give. The SUF-CMA caveat below now cites [RFC 10073 §9.2.2](https://www.rfc-editor.org/rfc/rfc10073.html#section-9.2.2), whose text matches the draft-16 section previously linked. The Microsoft sentence under *Real-World Usage* now states only what Microsoft's own [June 2026 Windows PQC post](https://techcommunity.microsoft.com/blog/microsoft-security-blog/new-windows-features-to-secure-today%E2%80%99s-data-in-a-post-quantum-world/4523370) and [August 2026 code-signing notice, KB5125813](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/08/next-generation-code-signing) say; the earlier statement that Microsoft "announced composite signature support for Windows code signing in 2026" appears in neither. The hook's "quantum-proof" lock is now described as post-quantum and believed secure against known quantum algorithms.

**Private-key size representation — reviewed 15 November 2026:** The 4,064-byte private key this lab reports is the **expanded** form, and is now labelled as such wherever it appears. `@noble/post-quantum` returns ML-DSA-65 secret keys in the 4,032-byte encoding of FIPS 204 (verified against the installed library), and the demo stores one beside the 32-byte Ed25519 seed. [RFC 10073 Appendix A](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-A) lists **64 bytes** for `id-MLDSA65-Ed25519-SHA512`, because Section 4 of that RFC requires the ML-DSA private key to be "the 32-byte seed value (ξ)" — so the two figures describe different serializations, not a disagreement. The public key (1,984 bytes) and signature (3,373 bytes) match that RFC row exactly.

## When to Use It

- Understanding why long-lived signatures (certificates, identity, legal records) are moving toward PQ/T hybrids during the migration period
- Teaching the "defense in depth" principle — security from multiple independent algorithm families
- Evaluating composite signatures for X.509 code-signing, CA hierarchies, SSH identity keys that must last 10+ years
- Comparing composite signatures to hybrid KEMs (different primitives, same philosophy)
- **Not for:** short-lived session tokens, JWT tokens (use ML-DSA alone once your stack supports it), situations where signature size is constrained (composites are 3,373 bytes vs 64 bytes classical-only)
- Do NOT deploy this code in production — it is a teaching demo of the composite construction; use a vetted implementation of the applicable published specification and protocol profile.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-hybrid-sign](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/)**

Generate a composite keypair with its Ed25519 and ML-DSA-65 component keys side by side, sign and verify a message (building the `M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)` representative and signing with both algorithms), then run the four break scenarios live. Each scenario builds a genuine forgery over *your* message plus the attacker's addition, under *your* context: halves the attacker has broken are signed with the live key so they genuinely verify, halves they have not are signed with a key pair the attacker generates for themselves — the strongest move actually available without the key — and the assembled signature goes to the real verifier. Every ✓/✗, the accept/reject line, and the sentence naming which half caught the forgery are read off `compositeVerify`'s output rather than off which button you pressed. Scenario 0 runs the same attack with nothing broken, so you can see both halves reject. A side-by-side panel compares composite vs single-algorithm size and security, with TLS/SSH/X.509 deployment context.

## Challenge: Predict Which Forgeries Pass

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-hybrid-sign/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| the component keys that an attacker recovered from four signers, six published signatures, and six targets, each with a signer, a message and a context | a list of six answers, in the order of the targets: `True` if the attacker can build an accepted signature that the signer never made |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then makes all keys and signatures with the same composite code as the exhibits. The attacker makes new halves with the keys it has, copies halves from the published signatures, and hands the best pair to the real verifier.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | With both keys of a signer every target passes. With one key only a message and context that this signer already signed passes, because the other half can be copied. |
| The starter, which answers `False` for every target | none | In every game at least two targets can be forged. |
| A program that always asks for both keys | none | Every scenario has a target that passes with one recovered key and one copied half. |
| The best guess without the scenario | 1 in 50 | The answers are drawn first. The 50 lists with at least two `True` and two `False` are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about keys that the attacker already has. It does not say how hard it is to recover one, and it does not test ML-DSA-65 or Ed25519.

The rules of the game are in `src/challenge/which-forgeries-pass.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `hybrid-sign-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else, so a small stand-in takes the place of ML-DSA-65. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

**Security scope:** The break scenarios test **new-message forgery** (EUF-CMA). Strong unforgeability (SUF-CMA) also forbids a different valid signature for a message already signed. These independently verified component signatures do not preserve that stronger guarantee when a component is compromised: an attacker can reuse the intact signature and replace the compromised component on the same message. This does not authorize a different message. See [RFC 10073 §9.2.2](https://www.rfc-editor.org/rfc/rfc10073.html#section-9.2.2) and the [CFRG chairs' discussion of 14 October 2026](https://mailarchive.ietf.org/arch/msg/cfrg/HaPTmTOFZSBSjw1vbhXCeya0tH8/). That discussion is not an adoption call or a final standard. Applications requiring SUF-CMA should not use Composite ML-DSA.


- Composite signatures protect against **single** algorithm breaks. A simultaneous break of both algorithms defeats the composite. The assumption is that independent algorithm families (discrete log vs lattice) don't fall at the same moment.
- 3,373-byte signatures are ~53× larger than Ed25519 alone. Protocols with tight size budgets (constrained IoT, blockchain transactions) may not tolerate this.
- Both components must be implemented correctly. A bug in either half weakens the composite to just the other algorithm's security.
- The composite label (`COMPSIG-MLDSA65-Ed25519-SHA512`) and prefix (`CompositeAlgorithmSignatures2025`) are domain separators — omitting them or using wrong values breaks interoperability even though local verification may still succeed.
- Ed25519 and ML-DSA-65 have different failure modes against side-channel attacks. Implementers must harden both components — composites don't auto-protect against timing attacks.

## Real-World Usage

The April 2026 IETF LAMPS `draft-ietf-lamps-pq-composite-sigs-16` revision is the older composite construction implemented by this lab for its X.509-oriented baseline; [RFC 10073](https://www.rfc-editor.org/info/rfc10073/) (November 2026, Proposed Standard) is now the published X.509 specification, but this demo does not claim conformance to it. TLS negotiation is being proposed separately in the active TLS working-group Internet-Draft `draft-ietf-tls-composite-mldsa-00`: it names `mldsa65_ed25519_sha512` but still uses placeholder `TBD7`, and IANA has not assigned a SignatureScheme value. SSH has a separate draft `draft-josefsson-ssh-ed25519mldsa65-01` (October 2025). Major PKI vendors (Entrust, DigiCert) have prototyped composite CA issuance. Microsoft's [June 2026 Windows post-quantum update](https://techcommunity.microsoft.com/blog/microsoft-security-blog/new-windows-features-to-secure-today%E2%80%99s-data-in-a-post-quantum-world/4523370) adds composite ML-DSA (ECDSA with ML-DSA, following the IETF drafts) to the Windows cryptography APIs and lists software signing only as a future direction, and its [August 2026 code-signing notice, KB5125813](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/08/next-generation-code-signing) says Windows signing "will transition to post-quantum signing in 2027" and "might use new algorithms and hybrid signature constructions"; neither document announces composite signatures for Windows code signing. The scheme is designed for the migration period (~2025–2035) while PQ crypto earns decades of cryptanalytic confidence.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-hybrid-sign
cd crypto-lab-hybrid-sign
npm install
npm run dev
```

## The Exhibits

A plain-language **primer** sits above the exhibits: a one-sentence hook, a dated standards-status note distinguishing the lab's LAMPS draft-16 construction baseline from the TLS draft's pending `TBD7` assignment, and a live **two-lock AND-gate diagram** (message M → classical Ed25519 lock + post-quantum ML-DSA-65 lock → AND gate → ACCEPT/REJECT) that lights green/red from the real verifier's output as you use Exhibits 2 and 3.

1. **Composite Keypair** — Live generation showing Ed25519 and ML-DSA-65 component keys side by side with sizes and security properties
2. **Sign and Verify** — Step-by-step composite signing with each term of the M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M) representative glossed inline (domain-separator prefix, algorithm label, caller context, pre-hash), the 3,373-byte signature drawn as two labelled halves (ML-DSA 3,309 B ‖ Ed25519 64 B) whose bytes flip in place when tampered, plus per-component verification with tamper and copy-hex buttons
3. **Break Scenarios** — A "why Shor breaks one but not the other" aside (elliptic-curve discrete log vs module lattices) precedes four simulations: a baseline attempt with nothing broken (both halves catch it), the ML-DSA lattice break (Ed25519 catches it), the quantum break of Ed25519 (ML-DSA catches it), and the residual double break (composite forged). All four are one code path: only *which signing key each half is forged with* varies. Halves the attacker has broken are signed with the live key so they genuinely verify; halves they have not are signed with the attacker's own freshly generated key. The forgery is over your current message and context — so the `ctx` binding is exercised — and each run also re-signs that forged message honestly to confirm a rejection is the forgery failing rather than the harness. Every ✓/✗ and every verdict sentence is derived from `compositeVerify`'s output. Nothing is narrated or faked.
4. **Composite vs Single Algorithm** — Side-by-side size and security comparison; TLS/SSH/X.509 deployment context
5. **Why This Matters** — The 25-year threat model, the crypto-lab story arc (KEMs + signatures), real-world deployment status
6. **Challenge** — Students write Python that predicts which signatures an attacker with some of the keys can forge, and then measure it. See [the Challenge](#challenge-predict-which-forgeries-pass)

## Stack

Vite + TypeScript strict + vanilla CSS. GitHub Pages. No backends. No `Math.random()` — all randomness via `crypto.getRandomValues` (inside `@noble` primitives). SHA-512 prehash via `@noble/hashes`.

## Accessibility & mobile

Targets WCAG 2.1 AA. Every text/background pair clears 4.5:1 in **both** light and dark themes (accent colours are darkened per-theme; solid button fills keep a fixed black/white label at ≥4.5:1) and focus indicators clear 3:1. Also: a single banner landmark (the shared crypto-lab header), skip link with a programmatic focus target, `aria-live` result regions, labelled form fields, `scope` row/column headers with a keyboard-scrollable table region, a screen-reader label on the redacted private key, 44px touch targets, 16px inputs (no iOS zoom), fluid type, and `prefers-reduced-motion` / `forced-colors` support. Layout reflows cleanly down to 320px.

## Tests

```
npm test
npm run test:a11y
```

Vitest unit tests covering: spec prefix/label/size constants, the `Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)` message representative (including the 255-byte context guard), clean round-trip, context binding, message binding, wrong-length rejection, per-component tamper detection, and the break scenarios (the no-break baseline is caught by both halves, both single breaks reject, the double break is genuinely forged and re-verifies on the exact bytes produced, and a forgery is bound to its context and its keypair). A same-message regression replaces only the compromised ML-DSA component, retains the original Ed25519 bytes, and checks acceptance for the original message plus rejection for a new message or context. A boot-time self-test also logs a sign/verify/tamper round-trip to the browser console.

The Playwright gate drives signing, verification, tampering, all four break scenarios, reflow and accessibility states. It also checks that the rendered standards note and this README describe the TLS assignment as pending, link the primary IETF/IANA sources, and contain no claim that the former numeric values are assigned.

The Challenge adds:

- 12 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

## The crypto-lab Suite

| Layer | Classical | Post-Quantum | Hybrid |
|---|---|---|---|
| Key exchange (KEM) | [crypto-lab-x3dh-wire](https://github.com/systemslibrarian/crypto-lab-x3dh-wire) | [crypto-lab-kyber-vault](https://github.com/systemslibrarian/crypto-lab-kyber-vault) | [crypto-lab-hybrid-wire](https://github.com/systemslibrarian/crypto-lab-hybrid-wire) |
| Signatures | [crypto-lab-ed25519-forge](https://github.com/systemslibrarian/crypto-lab-ed25519-forge) | [crypto-lab-dilithium-seal](https://github.com/systemslibrarian/crypto-lab-dilithium-seal) | **this repo** |

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Composite ML-DSA profile.** M. Ounsworth, J. Gray, M. Pala, J. Klaußner, S. Fluhrer. Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure. RFC 10073, RFC Editor, 2026. [doi:10.17487/RFC10073](https://doi.org/10.17487/RFC10073). The published composite signature profile referenced by the lab.
- **Hybrid signature combiners.** N. Bindel, U. Herath, M. McKague, D. Stebila. Transitioning to a Quantum-Resistant Public Key Infrastructure. Post-Quantum Cryptography – PQCrypto 2017, Springer, 2017, pp. 384–405. [doi:10.1007/978-3-319-59879-6_22](https://doi.org/10.1007/978-3-319-59879-6_22). Proposes combiners that join a classical and a post-quantum signature into one hybrid signature, so that a public key infrastructure can move to post-quantum keys; the lab’s Ed25519 + ML-DSA-65 composite, accepted only when both halves verify, is one such hybrid.
- **ML-DSA component.** National Institute of Standards and Technology (US). Module-lattice-based digital signature standard. FIPS 204, National Institute of Standards and Technology (U.S.), 2024. [doi:10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204). The defining standard for the module-lattice signature component.
- **Ed25519 component.** S. Josefsson, I. Liusvaara. Edwards-Curve Digital Signature Algorithm (EdDSA). RFC 8032, RFC Editor, 2017. [doi:10.17487/RFC8032](https://doi.org/10.17487/RFC8032). The signature-function and encoding reference for the classical component.
- **SHA-512 prehash specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines SHA-512, used for the message prehash in this lab’s documented composite-signature representative. The composite profile separately determines its prefix, algorithm label, context framing and component verification rules.
- **Quantum attack behind Scenario 2.** P. W. Shor. Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer. SIAM Journal on Computing 26(5), 1997, pp. 1484–1509. [doi:10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172). Gives polynomial-time algorithms for factoring and discrete logarithms on a hypothetical quantum computer; Scenario 2 (Q-Day) assumes a machine that runs this attack against Ed25519’s elliptic-curve discrete logarithm while ML-DSA-65 holds.
- **Quantum cost of breaking a 256-bit elliptic curve.** R. Babbush, A. Zalcman, C. Gidney, M. Broughton, T. Khattar, H. Neven, T. Bergamaschi, J. Drake, D. Boneh. Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations. PRX Quantum 7(3), 031001, 2026. [doi:10.1103/j3xf-bw18](https://doi.org/10.1103/j3xf-bw18). Estimates that Shor’s algorithm breaks the 256-bit elliptic curve discrete logarithm problem on secp256k1 with at most 1,200 or 1,450 logical qubits (two trade-offs against gate count), in minutes on superconducting hardware with fewer than half a million physical qubits; a concrete picture of the machine that Scenario 2 assumes against Ed25519.
- **Combiners that keep strong unforgeability.** J. Janneck. Bird of Prey: Practical Signature Combiners Preserving Strong Unforgeability. Advances in Cryptology – EUROCRYPT 2026, Springer, 2026, pp. 222–250. [doi:10.1007/978-3-032-25317-0_8](https://doi.org/10.1007/978-3-032-25317-0_8). Builds practical signature combiners that preserve strong unforgeability (SUF-CMA), the property Exhibit 3 says Composite ML-DSA does not keep once one component is compromised.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [Hybrid Guide](https://systemslibrarian.github.io/crypto-lab-hybrid-guide/)
- [Hybrid Wire](https://systemslibrarian.github.io/crypto-lab-hybrid-wire/)
- [PKI Chain](https://systemslibrarian.github.io/crypto-lab-pki-chain/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
