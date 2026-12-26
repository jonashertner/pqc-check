# The Quantum-Safe Mirage: Six Ways "Post-Quantum" Products Silently Fail Verification (and How Any Bank Board or Engineer Can Test Them in 60 Seconds)

*An independent technical field guide and reproducible verification method for engineers, security architects, risk committees, and general counsel.*

---

## Summary

Between August 2024 and late 2026, post-quantum cryptography moved from academic standardization into regulatory supervision. On 13 August 2024, NIST finalized its first three post-quantum standards: FIPS 203 (`ML-KEM` for key establishment), FIPS 204 (`ML-DSA` for lattice-based signatures), and FIPS 205 (`SLH-DSA` for stateless hash-based signatures). In June 2025, European Union Member States adopted the Coordinated Implementation Roadmap for Post-Quantum Cryptography, targeting high-risk sectors including finance by the end of 2030. On 9 July 2026, the Swiss Financial Market Supervisory Authority published FINMA Guidance 05/2026 (*Aufsichtsmitteilung 05/2026*), setting an expectation that supervised Swiss financial institutions establish a board-approved migration roadmap by mid-2027. In August 2026, the IETF published RFC 10024 standardizing hybrid `X25519MLKEM768` key exchange for TLS 1.3; in October 2026, NIST finalized NIST IR 8547, scheduling classical RSA and elliptic-curve public-key cryptography for deprecation after 2030 and disallowance after 2035.

Product brochures moved faster than production code. Across enterprise TLS deployments, VPN appliances, zero-knowledge proof systems, and compliance decks, the label "quantum-safe" is routinely attached to architectures that protect only one layer of a handshake, leave classical downgrades open, rely on unpatched SIMD assembly, conflate classical Interactive Oracle Proof (IOP) bits with Quantum Random Oracle Model (QROM) query bounds, or confuse a board policy memorandum with wire-level cryptographic evidence.

This field guide documents six empirically verified ways "post-quantum" deployments fail verification. Every example below rests strictly on published peer-reviewed measurements, publicly disclosed CVEs, finalized standards, official cybersecurity agency position papers, and open-source verification repositories. It ends with `pqc-check`, a zero-dependency Python 3 wrapper around OpenSSL 3.5+ / 4.1.0 that lets any engineer verify an authorized TLS endpoint or PEM certificate chain in under 60 seconds, accompanied by a ten-question vendor due-diligence checklist aligned with FINMA Guidance 05/2026.

---

## The Three Questions That Separate Verification From Marketing

Before inspecting any product or vendor attestation, separate three independent cryptographic properties that marketing summaries routinely blur into a single checkbox:

1. **Harvest-Now-Decrypt-Later (HNDL) Confidentiality (Key Exchange):** If an adversary records encrypted traffic today and obtains a Cryptographically Relevant Quantum Computer (CRQC) years from now, can they recover the session keys? Only standardized post-quantum or hybrid key establishment (such as RFC 10024 `X25519MLKEM768` in TLS 1.3, or RFC 9370 multiple key exchanges in IKEv2) closes this exposure. Bulk symmetric ciphers like AES-256 do not protect a session whose key was established with classical ECDHE or RSA.
2. **Authentication Integrity (Certificates and Signatures):** Does the endpoint prove its identity using a post-quantum or hybrid signature algorithm (such as FIPS 204 `ML-DSA` encoded under RFC 9881, or FIPS 205 `SLH-DSA`), or does it still authenticate with RSA-2048 or ECDSA P-256? Unlike HNDL confidentiality, an adversary cannot retroactively forge an already-completed handshake; quantum authentication risk materializes only once a CRQC exists in real time. Treating hybrid key exchange with classical certificates as "partial" rather than "finished" is essential for honest inventories.
3. **Downgrade and Implementation Surface:** Even when a server supports `X25519MLKEM768`, does it still accept legacy TLS 1.2 (which cannot negotiate ML-KEM at all), does its cloud origin drop back to classical TLS behind the CDN edge, and has its underlying cryptographic library been patched against verified constant-time and decapsulation CVEs?

Every one of the six failure modes below breaks at least one of these three properties while leaving a superficially plausible "post-quantum" badge intact.

---

## Failure Class 1: Half-Migrated TLS, Default-Off Cloud Policies, and Open TLS 1.2 Downgrades

The single largest empirical gap on the 2026 internet is the chasm between partial edge key exchange and end-to-end post-quantum transport.

In June 2026, Vanishka Mohan Dubey and Gaurav Varshney published *Measurement Study of Post-Quantum Readiness of Internet: 2026* (`arXiv:2606.16473`), scanning **32,011** internet domains across banking, government, and cloud infrastructure. Their measurements documented three sobering figures:

| Observed Property (`arXiv:2606.16473`, 32,011 domains) | Measured Share | Security Interpretation |
| :--- | :--- | :--- |
| Hybrid PQC TLS 1.3 key exchange (e.g., `X25519MLKEM768`) | **49.3%** | Protects negotiated TLS 1.3 sessions from HNDL when clients offer it |
| Hybrid or post-quantum certificate chains | **0.00%** | Authentication remains 100% classical (RSA / ECDSA) across the sample |
| Domains still negotiating legacy TLS 1.2 | **15.70%** | Concentrated in banking and government; zero ML-KEM protection possible |

Three quiet operational failure modes hide behind that 49.3% headline:

- **Edge-to-client PQC masking classical origins:** Major CDN and edge networks (such as Cloudflare's visitor-to-edge TLS 1.3 and Microsoft Azure Front Door / App Service ingress) enable `X25519MLKEM768` automatically for modern browsers. Yet traffic terminates at the edge and is re-encrypted to the origin server. Unless the origin link also negotiates hybrid PQC (for example, via updated origin TLS stacks or Cloudflare's Automatic Key Exchange / PQ tunnels), the second hop across transit networks can remain classical ECDHE.
- **Opt-in cloud load-balancer policies:** On AWS Application Load Balancers (ALB), hybrid PQC support requires explicitly attaching a PQ-enabled security policy (such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`) rather than assuming existing infrastructure-as-code listeners upgraded automatically; similarly, AWS SDK endpoints (S3, KMS, Secrets Manager) negotiate `X25519MLKEM768` only when clients run updated CRT-based runtimes, which must be verified in CloudTrail (`tlsDetails.keyExchange`) rather than assumed from cloud release notes.
- **Open TLS 1.2 downgrade surfaces:** A server configured with `X25519MLKEM768` in TLS 1.3 that simultaneously leaves TLS 1.2 enabled lets older API clients, middleware libraries, or active network downgrades negotiate classical `ECDHE-RSA` handshakes silently. Because RFC 10024 applies exclusively to TLS 1.3, any TLS 1.2 fallback completely bypasses ML-KEM.

A related trap is **obsolete pre-standardization drafts**: deployments still negotiating `X25519Kyber768Draft00` (code point `0x6399`) instead of finalized RFC 10024 `X25519MLKEM768` (`0x11EC`) fail interoperability with standards-compliant clients and silently fall back to classical `X25519`.

---

## Failure Class 2: AES-256 Rebranding and Silent VPN Key-Exchange Fallbacks

A recurring claim in enterprise security datasheets states that a product is "quantum-resistant" because it encrypts data at rest or in transit with **AES-256** and hashes with **SHA-256** or **SHA-384**.

The symmetric statement is mathematically true and operationally misleading. Against symmetric block ciphers, Grover's quantum search algorithm offers at best a quadratic speedup (and substantially less once circuit depth and error-correction overhead are accounted for), leaving AES-256 with a comfortable post-quantum security margin. AES-256 never needed replacing. What breaks in polynomial time under Shor's algorithm is the **asymmetric key exchange** that establishes the AES-256 session key.

If a TLS gateway or IPsec VPN encrypts bulk payloads with AES-256-GCM after negotiating the session key via classical Elliptic-Curve Diffie-Hellman (X25519 or P-256) or RSA key transport, an adversary recording the ciphertext today will recover the AES-256 key directly from the handshake transcript once a CRQC is available. Calling that tunnel "quantum-safe" because of AES-256 is equivalent to reinforcing a vault door while leaving the combination taped to the front panel.

Even where VPN appliances do implement the IETF standards for hybrid IPsec, **RFC 9242** (IKE Intermediate Exchange) and **RFC 9370** (Multiple Key Exchanges in IKEv2, pairing classical Diffie-Hellman with ML-KEM), two silent failures appear routinely in field audits:

1. **Permissive fallback without alerting:** When a gateway is configured with hybrid PQC as "preferred" alongside classical IKEv2 proposals for migration compatibility, a misconfigured remote peer or MTU/fragmentation drop on larger ML-KEM payloads causes the tunnel to fall back to classical Diffie-Hellman. The VPN stays green in network monitoring dashboards while silently losing all HNDL protection.
2. **Pre-shared key (PSK) confusion:** RFC 8784 (mixing a high-entropy out-of-band symmetric pre-shared key into IKEv2) genuinely resists HNDL if and only if the PSK is high-entropy, rotated safely, and never transmitted over a classical asymmetric channel. Reusing static, low-entropy, or classically provisioned keys does not substitute for RFC 9370 hybrid KEM negotiation.

---

## Failure Class 3: Quantum Key Distribution (QKD) and Proprietary Cryptographic Detours

A third pattern bypasses NIST-standardized mathematics altogether, proposing either hardware **Quantum Key Distribution (QKD)** links or proprietary "quantum-entropy" algorithms as drop-in replacements for post-quantum cryptography.

Western national cybersecurity authorities have reached an unusually clear consensus on QKD. In **January 2024**, **ANSSI** (France), **BSI** (Germany), **NLNCSA** (Netherlands), and the **Swedish National Communications Security Authority** (Swedish Armed Forces) issued a joint position paper concluding that QKD suffers severe physical and functional limitations, lacks overall security maturity, applies at best to narrow niche point-to-point scenarios, and must not divert resources from migrating to Post-Quantum Cryptography. Both the **UK NCSC** white paper and **US NSA** guidance reach the same technical conclusion, citing four structural constraints:

1. **No built-in authentication:** QKD distributes shared random bits across an optical link; it does **not** authenticate the communicating parties. Preventing an active man-in-the-middle attack still requires classical or post-quantum digital signatures or pre-distributed symmetric keys. Compromising that authentication layer compromises the entire QKD channel.
2. **No end-to-end internet security:** Photons attenuate over optical fiber. Beyond metropolitan distances, QKD networks require intermediate **trusted relay nodes** where keys exist in plaintext inside physical hardware boxes, replacing cryptographic security with physical perimeter trust at every hop.
3. **Physical implementation side channels:** Theoretical proofs of QKD assume idealized single-photon sources and detectors. Real optical hardware has repeatedly exhibited detector-blinding, Trojan-horse, and timing side channels that do not vanish merely because a brochure cites quantum mechanics.
4. **Trivial denial of service:** Because QKD halts key generation whenever the quantum bit error rate (QBER) rises, minimal optical line interference easily degrades availability.

Proprietary non-standard ciphers marketed as "post-quantum" or "quantum-random" fail for an even simpler reason: they violate Kerckhoffs's principle and bypass the multi-year global cryptanalysis behind NIST FIPS 203, 204, and 205. For regulated financial institutions subject to FINMA Guidance 05/2026 or EU DORA, deploying unstandardized proprietary cryptography adds audit risk rather than reducing quantum exposure.

---

## Failure Class 4: Real FIPS 203, FIPS 204, and Hybrid Implementation CVEs

Selecting the right standard is necessary; it is not sufficient. Between 2024 and 2026, five publicly disclosed implementation vulnerabilities demonstrated that standardized FIPS 203, FIPS 204, and hybrid PQ/T deployments can fail silently through subtle code errors in assembly optimizations, boundary checks, and curve validation:

| Public Identifier | Affected Component & Versions | Technical Root Cause | Security Impact & Fix |
| :--- | :--- | :--- | :--- |
| **`CVE-2026-10097`** (High, CVSS ~8.3) | **wolfSSL** 5.7.0 to 5.9.1 (`mlkem_cmp_avx2`, x86_64 AVX2) | ML-KEM-1024 ciphertext comparison during Fujisaki-Okamoto re-encryption checked only **1,536 of 1,568 bytes**, skipping the final 32 bytes. | Bypassed implicit rejection, broke IND-CCA2 security, and enabled chosen-ciphertext key recovery against static keys. Fixed in **wolfSSL 5.9.2** (23 June 2026). |
| **`CVE-2026-6330`** (Medium, CVSS ~6.3 to 6.5) | **wolfSSL** 5.7.4 to 5.9.1 (ARM64 NEON assembly path) | Incorrect SIMD assembly instruction caused ML-KEM ciphertext comparison to leave **784 of 1,568 bytes** unchecked. | Undermined Fujisaki-Okamoto implicit rejection and weakened IND-CCA2 security on ARM64 builds. Fixed in **wolfSSL 5.9.2** (23 June 2026). |
| **`CVE-2026-24850`** (Moderate) | **RustCrypto `ml-dsa`** crate `>= 0.0.4`, `< 0.1.0-rc.4` | Regression changing `<` to `<=` in the `monotonic()` hint-index helper during signature decoding. | Accepted malformed ML-DSA signatures containing duplicate hint indices, violating FIPS 204 / RFC 9881 strict monotonicity (reported by Oren Yomtov, Fireblocks). Fixed in **`0.1.0-rc.4`**. |
| **`KyberSlash`** / **`CVE-2024-36405`** | Reference Kyber / ML-KEM C implementations (`liboqs` and downstream libraries) | Secret-dependent division instructions and compiler-introduced control-flow branches (e.g., Clang `-Os` / `-O1`) leaked secret timing. | Full secret-key recovery demonstrated on Arm Cortex-A7 and Cortex-M4 in minutes to hours (Bernstein et al., *IACR TCHES 2025* Issue 2, CHES 2025 Best Paper). Patched upstream; mitigated via constant-time arithmetic and Valgrind taint checking. |
| **`CVE-2026-102824`** (Medium) | **`russh`** prior to 0.63.0 (`hybrid_mlkem.rs`) | Hybrid ML-KEM-768 + X25519 key exchange omitted validation rejecting a 32-byte all-zero X25519 peer public key. | A peer could force the classical X25519 shared secret to zero, silently stripping classical defense-in-depth and downgrading the hybrid combiner to single-algorithm security. Fixed in **`russh 0.63.0`**. |

The lesson for engineering leads and procurement committees is concrete: asking "Do you support ML-KEM?" is obsolete. The operational question is **"Which exact cryptographic library, version, CPU assembly path, and Software Bill of Materials (SBOM) builds your ML-KEM/ML-DSA code, and how do you track FIPS 203/204 CVEs?"**

---

## Failure Class 5: The Post-Quantum Zero-Knowledge and QROM Mirage

A subtler mirage has emerged across blockchain infrastructure, verifiable computation, and privacy-preserving financial systems: claiming **"128-bit post-quantum security"** solely because a zero-knowledge proof system avoids elliptic curves and uses hash-based commitments (FRI, STIR, or WHIR over Merkle trees).

Hash-based proof systems do eliminate Shor's algorithm against discrete logarithms. That does not make a classical 128-bit Interactive Oracle Proof (IOP) into a 128-bit post-quantum non-interactive proof.

The Ethereum Foundation maintains **`ethereum/soundcalc`**, an exemplary open-source universal soundness calculator that tracks concrete round-by-round soundness across production hash-based zkVMs. Inspecting live `ethereum/soundcalc` (`HEAD aa65454`, 26 December 2026) alongside the formal Quantum Random Oracle Model (QROM) BCS security reduction proved by Alessandro Chiesa, Zijing Di, Zihan Hu, and Yuxi Zheng (**`CDHZ25`**, IACR ePrint `2025/2166`, **EUROCRYPT 2026**, Theorem 11.3) exposes three numbers that marketing copy routinely omits:

1. **Classical IOP bits are not quantum query bits (`log2 T_Q`):** Under `CDHZ25` Theorem 11.3 (at soundness error `eps <= 1/2`), a hash-based BCS proof system with **128 bits** of classical IOP round-by-round soundness over a **256-bit** Merkle hash achieves **59.34 bits** of proven QROM query security, against a generic Grover/BHT attack ceiling of **63.65 bits** (`min(lambda_rbr / 2 + log2(pi / 4), lambda_H / 3)`).
2. **Proof-of-Work grinding halves under Grover:** Several production zkVMs in `ethereum/soundcalc` (`aa65454`) rely heavily on Fiat-Shamir Proof-of-Work (PoW) grinding to reach 100-bit or 128-bit classical IOP targets: for example, SP1 v6.1.0 (100b UDR, 16b core / 22b shrink PoW, 248b hash), OpenVM2 v2.0.0 (100b, 20b PoW), Pico v3.1.1 (128b, 20b PoW), Venus v0.1.6 (128b JBR; 111b UDR on its `Dma` circuit vs. 63b zkVM-wide UDR minimum on `Final`, 16b to 23b PoW), ZisK v1.4.0-alpha (128b JBR; 111b UDR on its `Main` circuit vs. 44b zkVM-wide UDR minimum on `Final_Compressed`, 24b to 27b PoW), and zkDTVM v0.8.0 (mixed at zkVM level: 128b UDR on `core` circuits and 128b JBR on `root_shrink`, 20b PoW, 248b hash), alongside checked-in sub-100b configurations such as RISC0 (48b JBR), Miden (55b JBR), and Airbender (67b JBR, 28b PoW). Under Grover's algorithm, `g` bits of classical PoW grinding contribute at most `g / 2` quantum query bits.
3. **What provable `Q-128` actually requires:** Under `CDHZ25` Theorem 11.3 (at `eps <= 1/2`), achieving **128 bits of provable QROM query security** requires at least **265.32 classical IOP bits** (`lambda_rbr >= 256 + log2(640)`) **and** a Merkle hash output width of at least **398 bits** (meaning SHA-512 in practice, not 248-bit Poseidon2 or 256-bit SHA-256, whose `CDHZ25` cubic Merkle extraction bound caps provable QROM security at **77.79 to 80.70 bits**, distinct from the generic BHT quantum collision ceiling `lambda_H / 3` of **82.67 to 85.33 bits**).

The `ethereum/soundcalc` repository itself is transparent about classical round-by-round regimes; the mirage arises when downstream product pitches quote a classical IOP figure (or a 100-bit UDR figure padded with 20-bit PoW) as "128-bit post-quantum security" without separating classical bits from QROM query bits.

---

## Failure Class 6: Paper-Only Governance Checklists Under FINMA Guidance 05/2026 and EU DORA

The sixth failure mode is organizational rather than algorithmic: mistaking a slide deck or generic vendor comfort letter for verifiable readiness.

Between November 2025 and January 2026, FINMA surveyed **60** authorized Swiss financial institutions (banks, insurers, collective asset managers, and financial market infrastructures). The results published in **FINMA Guidance 05/2026** on **9 July 2026** showed a stark split between perception and engineering:

- Roughly **two-thirds** of surveyed institutions expected to face quantum-related cyber risks within seven years.
- Yet **72%** had neither planned nor implemented any quantum-safe encryption measures.
- Only **8%** possessed a specific post-quantum migration roadmap (even though **76%** acknowledged the value of a cryptographic inventory).

FINMA did not need a new statute to act. Guidance 05/2026 clarified that existing technology-neutral operational resilience rules, including **FINMA Circular 2023/1** (*Operational risks and resilience - banks*, in force since 1 January 2024, with full resilience framework alignment for supervisory categories 1 to 3 by 1 January 2026), already encompass quantum cyber risks. FINMA explicitly expects supervised institutions to:

1. Establish a **board-approved PQC migration roadmap by mid-2027 at the latest**;
2. Build a **cryptographic inventory** (Cryptographic Bill of Materials, CBOM) across both internal systems and external third-party software suppliers;
3. Prioritize mitigation of **Harvest-Now-Decrypt-Later** exposure for long-lived confidential financial data; and
4. Embed **crypto-agility** requirements into outsourcing contracts and vendor lifecycles.

Across the border, the **EU Coordinated Implementation Roadmap for Post-Quantum Cryptography** (adopted June 2025) sets parallel milestones: initial inventories and pilots by the **end of 2026**, full transition for high-risk sectors (explicitly including financial services) by the **end of 2030**, and medium-risk systems by the **end of 2035**, flowing operationally into binding ICT risk and third-party oversight under **EU DORA** (Regulation (EU) 2022/2554). NIST IR 8547 (finalized October 2026) reinforces the same horizon globally: deprecation of RSA and ECC after 2030 and disallowance after 2035.

A board paper asserting that "our cloud and core-banking suppliers are monitoring PQC" does not survive either a FINMA supervisory review or a DORA audit. Only verifiable inventories, wire-level handshake captures, SBOM patch records, and contractual crypto-agility clauses do.

---

## Testing Any Authorized Endpoint in 60 Seconds With `pqc-check`

To move the conversation from marketing slides to wire-level facts, this guide ships with **`pqc-check`** (`pqc_check.py`), a zero-dependency Python 3 CLI wrapping **OpenSSL 3.5+ / 4.1.0** (released 8 April 2025 and 23 October 2026 respectively, both providing native FIPS 203 `ML-KEM`, FIPS 204 `ML-DSA`, and FIPS 205 `SLH-DSA`).

> **Authorization Scope Notice:** Run `pqc-check` strictly against endpoints, staging environments, VPN/TLS gateways, or local PEM files that your organization owns or has explicit written authorization to test. `pqc-check` performs passive, browser-equivalent TLS handshakes only (plus an optional `--single-handshake` flag that limits testing to exactly one TLS handshake).

### Prerequisites

On macOS (Apple Silicon or Intel), install OpenSSL 4.1.0 (or 3.5 LTS) alongside Python 3:

```sh
brew install openssl@4
/opt/homebrew/bin/openssl version
# Expected: OpenSSL 4.1.0 23 Oct 2026 (or OpenSSL 3.5.x+)
```

### Usage

```sh
# 1. Inspect an authorized TLS endpoint (terminal scorecard + FINMA 05/2026 summary)
python3 pqc_check.py your-authorized-host.internal:443

# 2. Emit machine-readable JSON for CBOM / CI pipelines
python3 pqc_check.py your-authorized-host.internal:443 --json

# 3. Strict single-handshake mode (skip legacy TLS 1.2 / classical TLS 1.3 fallback checks)
python3 pqc_check.py your-authorized-host.internal:443 --single-handshake

# 4. Inspect a local PEM certificate or chain completely offline (zero network traffic)
python3 pqc_check.py --cert /path/to/server-chain.pem
```

### Live Output Against Local Self-Hosted OpenSSL 4.1.0 Test Servers

To verify `pqc-check` without touching any external third-party host, the companion test suite (`test_pqc_check.py`) spins up four real local `127.0.0.1` OpenSSL 4.1.0 `s_server` instances on ephemeral ports and asserts every classification end-to-end:

| Local Test Server (`127.0.0.1`, OpenSSL 4.1.0) | Negotiated Wire Parameters | `pqc-check` Verdict | Exit Code |
| :--- | :--- | :--- | :--- |
| 1. Legacy TLS 1.2 + RSA-2048 | `TLSv1.2`, `ECDHE-RSA-AES256-GCM-SHA384`, RSA-2048 cert | `FAIL`: Legacy TLSv1.2 + Classical KEX + Classical Cert | `2` |
| 2. Classical TLS 1.3 + X25519 + RSA-2048 | `TLSv1.3`, `X25519`, RSA-2048 cert | `FAIL`: Classical KEX + Classical Cert | `2` |
| 3. Half-Migrated Hybrid TLS 1.3 + RSA-2048 | `TLSv1.3`, `X25519MLKEM768` (RFC 10024), RSA-2048 cert | `PARTIAL`: Hybrid PQC KEX, Classical RSA Auth | `1` |
| 4. Full PQC TLS 1.3 + `ML-DSA-65` | `TLSv1.3`, `X25519MLKEM768`, `ML-DSA-65` cert & handshake sig | `PASS`: Hybrid PQC KEX + FIPS 204/205 ML-DSA-65 Auth | `0` |

Below is verbatim output captured from local self-hosted OpenSSL 4.1.0 servers demonstrating how `pqc-check` separates **HNDL Key-Exchange Protection**, **Authentication Protection**, and **Downgrade Surface**:

#### Example A: Half-Migrated Hybrid TLS 1.3 With Open TLS 1.2 Downgrade (`PARTIAL`)

```text
==========================================================================
pqc-check v1.0.0 | Passive Post-Quantum TLS & X.509 Verifier
OpenSSL : OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)
Time UTC: 2026-12-26T21:44:08Z
Target  : 127.0.0.1:52556 (SNI: localhost)
--------------------------------------------------------------------------
VERDICT : [PARTIAL] Hybrid PQC KEX, Classical RSA Auth
--------------------------------------------------------------------------
1. TLS HANDSHAKE & KEY EXCHANGE (HNDL PROTECTION)
   Protocol       : TLSv1.3
   Cipher Suite   : TLS_AES_256_GCM_SHA384
   Negotiated KEX : X25519MLKEM768 [HYBRID_PQC]
   Standard Ref   : RFC 10024 / NIST FIPS 203 Hybrid PQ/T
   Handshake Size : read 2392 B / written 1616 B

2. SERVER AUTHENTICATION & CERTIFICATE CHAIN
   Handshake Sig  : rsa_pss_rsae_sha256 [CLASSICAL]
   Chain Verify   : code 0 (ok)
   Leaf           : Subject=CN=localhost | Issuer=CN=localhost
                    PubKey=rsaEncryption (2048 bit) [CLASSICAL]
                    CertSig=sha256WithRSAEncryption [CLASSICAL]

3. CLASSICAL FALLBACK & DOWNGRADE SURFACE
   Legacy TLS 1.2 : ACCEPTED (ECDHE-RSA-AES256-GCM-SHA384)
   Classic TLS 1.3: ACCEPTED (X25519)
   Surface Status : TLS12_DOWNGRADE_OPEN

--------------------------------------------------------------------------
FINMA GUIDANCE 05/2026 EVIDENCE SUMMARY
   Reference      : FINMA Guidance 05/2026 (9 July 2026) / NIST FIPS 203, 204, 205 / NIST IR 8547 / RFC 10024
   HNDL KEX       : PROTECTED_HYBRID_FIPS203
   Authentication : CLASSICAL_AUTH_ONLY
   Downgrade Risk : TLS12_DOWNGRADE_OPEN
   - HNDL confidentiality: Negotiated X25519MLKEM768 (RFC 10024 / NIST FIPS 203) protects recorded TLS 1.3 session transcripts against retrospective quantum decryption.
   - Authentication: Classical certificate (rsaEncryption, 2048 bit). Acceptable for short-lived public WebPKI while CA PQC chains mature, but document in your FINMA 05/2026 cryptographic inventory and roadmap (due mid-2027).
   - Downgrade surface: Server STILL ACCEPTS legacy TLS 1.2 (which cannot negotiate ML-KEM). Disable TLS 1.2 on sensitive financial endpoints to eliminate HNDL fallback exposure.
==========================================================================
```

#### Example B: Full PQC TLS 1.3 (`X25519MLKEM768` + `ML-DSA-65`, Strict PQC Only) (`PASS`)

```text
==========================================================================
pqc-check v1.0.0 | Passive Post-Quantum TLS & X.509 Verifier
OpenSSL : OpenSSL 4.1.0 23 Oct 2026 (Library: OpenSSL 4.1.0 23 Oct 2026)
Time UTC: 2026-12-26T21:44:08Z
Target  : 127.0.0.1:52562 (SNI: localhost)
--------------------------------------------------------------------------
VERDICT : [PASS] Hybrid PQC KEX + FIPS 204/205 ML-DSA-65 Auth
--------------------------------------------------------------------------
1. TLS HANDSHAKE & KEY EXCHANGE (HNDL PROTECTION)
   Protocol       : TLSv1.3
   Cipher Suite   : TLS_AES_256_GCM_SHA384
   Negotiated KEX : X25519MLKEM768 [HYBRID_PQC]
   Standard Ref   : RFC 10024 / NIST FIPS 203 Hybrid PQ/T
   Handshake Size : read 10174 B / written 1616 B

2. SERVER AUTHENTICATION & CERTIFICATE CHAIN
   Handshake Sig  : mldsa65 [PQC_STANDARD]
   Chain Verify   : code 0 (ok)
   Leaf           : Subject=CN=localhost | Issuer=CN=localhost
                    PubKey=ML-DSA-65 (FIPS 204 Cat 3, 1,952 B pubkey) [PQC_STANDARD]
                    CertSig=ML-DSA-65 [PQC_STANDARD]

3. CLASSICAL FALLBACK & DOWNGRADE SURFACE
   Legacy TLS 1.2 : REJECTED
   Classic TLS 1.3: REJECTED
   Surface Status : STRICT_PQC_ONLY

--------------------------------------------------------------------------
FINMA GUIDANCE 05/2026 EVIDENCE SUMMARY
   Reference      : FINMA Guidance 05/2026 (9 July 2026) / NIST FIPS 203, 204, 205 / NIST IR 8547 / RFC 10024
   HNDL KEX       : PROTECTED_HYBRID_FIPS203
   Authentication : PQC_VERIFIED_CHAIN
   Downgrade Risk : STRICT_PQC_ONLY
==========================================================================
```

Notice the handshake byte counts printed directly by OpenSSL 4.1.0: moving from classical TLS 1.3 (1,397 B read) to hybrid `X25519MLKEM768` + RSA-2048 adds ~1 KiB (2,392 B read), while adding an `ML-DSA-65` certificate and handshake signature brings the server flight to 10,174 B read. Engineers planning MTU sizing, middlebox compatibility, and HSM capacity for FINMA 05/2026 roadmaps can measure exact wire overhead locally in seconds.

---

## Companion Checklist & Public-Good License

For boards, procurement teams, CISOs, and legal counsel preparing vendor schedules ahead of the **mid-2027** FINMA Guidance 05/2026 roadmap expectation and the **2030** EU PQC Roadmap deadline, see the companion document: **`FINMA_05_2026_VENDOR_CHECKLIST.md`** (Ten Concrete Questions for Vendor Procurement, Contract Schedules, and Annual ICT Risk Reviews).

All tools and documentation in this release are published as non-commercial public-good resources with zero trackers, zero cookies, and zero external dependencies (code dual-licensed MIT / Apache-2.0; prose released under CC-BY-4.0).

---

## Primary References

1. **FINMA Guidance 05/2026** (*Aufsichtsmitteilung 05/2026: Quantum Computing*), Swiss Financial Market Supervisory Authority, 9 July 2026; and **FINMA Circular 2023/1** (*Operational risks and resilience - banks*), in force 1 January 2024.
2. **NIST FIPS 203** (*ML-KEM*), **FIPS 204** (*ML-DSA*), and **FIPS 205** (*SLH-DSA*), National Institute of Standards and Technology, 13 August 2024.
3. **NIST IR 8547** (*Transition to Post-Quantum Cryptography Standards*), Initial Public Draft November 2024, Final October 2026.
4. **IETF RFC 10024** (*Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*), August 2026; **RFC 9881** (*X.509 Algorithm Identifiers for ML-DSA*); **RFC 9242** and **RFC 9370** (*Multiple Key Exchanges in IKEv2*).
5. Vanishka Mohan Dubey and Gaurav Varshney, *Measurement Study of Post-Quantum Readiness of Internet: 2026*, `arXiv:2606.16473`, June 2026.
6. ANSSI, BSI, NLNCSA, and Swedish National Communications Security Authority, *Position Paper on Quantum Key Distribution*, January 2024; UK NCSC QKD White Paper; US NSA Quantum Key Distribution Guidance.
7. European Commission / NIS Cooperation Group, *A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography*, June 2025; Regulation (EU) 2022/2554 (**DORA**).
8. Public Vulnerability Advisories: **`CVE-2026-10097`** and **`CVE-2026-6330`** (wolfSSL 5.9.2, 23 June 2026); **`CVE-2026-24850`** (RustCrypto `ml-dsa` `0.1.0-rc.4`); **`CVE-2026-102824`** (`russh` `0.63.0`); Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Matthias J. Kannwischer et al., *KyberSlash: Exploiting secret-dependent division timings in Kyber implementations*, *IACR TCHES 2025*, Issue 2 (**CHES 2025 Best Paper Award**) and **`CVE-2024-36405`**.
9. Alessandro Chiesa, Zijing Di, Zihan Hu, and Yuxi Zheng, *How to Prove Post-Quantum Security for Succinct Non-Interactive Reductions* (`CDHZ25`), IACR ePrint `2025/2166`, **EUROCRYPT 2026**; and Ethereum Foundation, **`ethereum/soundcalc`** (`HEAD aa65454`, 26 December 2026).
10. OpenSSL Project, **OpenSSL 3.5.0 LTS** (8 April 2025) and **OpenSSL 4.1.0** (23 October 2026).
