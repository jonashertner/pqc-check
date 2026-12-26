# FINMA Guidance 05/2026 Vendor Interrogation Checklist

**Ten Concrete Technical, Contractual, and Cryptographic Questions for Financial Institutions, Boards, CISOs, and Legal Counsel**

*Aligned with FINMA Guidance 05/2026 (9 July 2026), FINMA Circular 2023/1, NIST FIPS 203/204/205, NIST IR 8547 (Final, October 2026), IETF RFC 10024 / RFC 9881 / RFC 9370, and the EU Coordinated Implementation Roadmap for Post-Quantum Cryptography / EU DORA.*

---

## Purpose and How to Use This Sheet

In **FINMA Guidance 05/2026** (9 July 2026), FINMA reported that while roughly two-thirds of 60 surveyed Swiss financial institutions expect quantum-related cyber risk within seven years, **72%** had neither planned nor implemented quantum-safe measures and only **8%** held a concrete migration roadmap. FINMA clarified that existing operational resilience obligations (including **FINMA Circular 2023/1**) already cover quantum risks, and expects supervised institutions to establish a **board-approved PQC migration roadmap by mid-2027**, maintain cryptographic inventories covering third-party suppliers, prioritize Harvest-Now-Decrypt-Later (HNDL) protection, and embed crypto-agility into outsourcing lifecycles. Under the **EU PQC Roadmap** (June 2025) and **EU DORA** (Regulation (EU) 2022/2554), financial services are categorized as high-risk infrastructure targeting full transition by the **end of 2030**.

This ten-question checklist is designed to be attached directly to RFPs, third-party ICT risk questionnaires, SaaS/core-banking renewals, and annual audit-committee packs. Every question specifies the **exact verifiable artifact** to demand from a supplier and the **exact red-flag response** that requires escalation or a contractual remediation milestone.

> **Verification Hygiene:** Run `pqc-check` or `openssl s_client` strictly against staging or production endpoints that your institution owns or has explicit authorization from the supplier to test.

---

## The 10 Vendor Interrogation Questions

### Question 1: Exact Negotiated TLS 1.3 Key-Exchange Group (RFC 10024 / FIPS 203)
- **Regulatory & Standard Anchor:** FINMA Guidance 05/2026 (HNDL mitigation); NIST FIPS 203 (`ML-KEM`); IETF RFC 10024 (`X25519MLKEM768`, code point `0x11EC`; `SecP256r1MLKEM768`; `SecP384r1MLKEM1024`).
- **Question to Put in Writing:** Which exact TLS 1.3 named groups does every customer-facing, API, and service-to-service endpoint negotiate today, and is finalized FIPS 203 / RFC 10024 hybrid key exchange enabled by default on all production listeners (including load balancers, API gateways, and origin hops behind CDNs)?
- **Wire-Level / Documentary Proof to Demand:**
  - Timestamped `pqc-check --json` or `openssl s_client -groups X25519MLKEM768` output on an authorized staging/production endpoint showing `Protocol: TLSv1.3` and `Negotiated TLS1.3 group: X25519MLKEM768` (or `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`).
  - For cloud deployments (e.g., AWS ALB/ELB, Azure Front Door, Cloudflare), the exact load-balancer security policy name (such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`) and documentation of edge-to-origin TLS configuration.
- **Red-Flag Answers:**
  - "We use TLS 1.3 with AES-256-GCM, which is already quantum-resistant." (Conflates bulk symmetric cipher with classical ECDHE key exchange.)
  - "Our CDN handles post-quantum automatically," with zero evidence covering origin or API endpoints.
  - Negotiating obsolete pre-FIPS draft groups such as `X25519Kyber768Draft00` (`0x6399`).
- **Pass Criteria:** Reproducible handshake capture proving finalized RFC 10024 hybrid key exchange on both ingress edge and backend/API transport hops carrying confidential financial data.

---

### Question 2: Legacy TLS 1.2 and Classical-Only Fallback / Downgrade Surface
- **Regulatory & Standard Anchor:** FINMA Guidance 05/2026 (HNDL mitigation); FINMA Circular 2023/1 (cyber and critical data risk); NIST IR 8547 (deprecation after 2030, disallowance after 2035).
- **Question to Put in Writing:** Do your production TLS and API endpoints still accept legacy TLS 1.2 connections (which cannot negotiate ML-KEM), and on closed B2B / institution-to-institution links, can you enforce PQC-only TLS 1.3 without silent fallback to classical ECDHE?
- **Wire-Level / Documentary Proof to Demand:**
  - `pqc-check` downgrade section (`downgrade.accepts_tls12`, `downgrade.accepts_classical_tls13`) or explicit `openssl s_client -tls1_2` rejection evidence for sensitive financial APIs.
  - Telemetry showing the percentage of production sessions currently negotiating TLS 1.2 or classical TLS 1.3, plus a dated cutoff schedule for retiring TLS 1.2.
- **Red-Flag Answers:**
  - "TLS 1.2 must remain enabled indefinitely for backwards compatibility" on sensitive B2B settlement or custody APIs, with no compensating isolated listener or retirement date.
  - Inability to report what fraction of live traffic negotiates hybrid PQC vs. classical fallback.
- **Pass Criteria:** TLS 1.2 disabled on sensitive B2B/API endpoints (or isolated to a non-sensitive legacy listener with a dated sunset), plus active monitoring that alerts on unexpected classical downgrade.

---

### Question 3: Authentication, X.509 Certificate Chains, and Code-Signing Roadmap (FIPS 204 / 205)
- **Regulatory & Standard Anchor:** FINMA Guidance 05/2026 (cryptographic inventory & roadmap by mid-2027); NIST FIPS 204 (`ML-DSA`); NIST FIPS 205 (`SLH-DSA`); IETF RFC 9881; NIST IR 8547.
- **Question to Put in Writing:** What algorithms sign your TLS leaf certificates, intermediate/root CAs, internal mTLS identities, SAML/OIDC tokens, and firmware/software release binaries today, and what is your concrete engineering milestone schedule for migrating PKI and code signing to FIPS 204 (`ML-DSA`) or FIPS 205 (`SLH-DSA`)?
- **Wire-Level / Documentary Proof to Demand:**
  - Output of `pqc-check --cert` across current certificate chains (explicitly distinguishing classical RSA/ECDSA certificates from PQC chains) plus a documented PKI / HSM / code-signing migration schedule citing RFC 9881 and FIPS 204/205.
  - Confirmation of HSM firmware support for `ML-DSA` and `SLH-DSA` (or hardware replacement timeline if current HSMs cannot be firmware-upgraded).
- **Red-Flag Answers:**
  - Claiming "100% post-quantum TLS" when `pqc-check` shows `rsaEncryption` or `ECDSA` certificates with no PKI or code-signing migration plan.
  - Firmware, mobile apps, or hardware appliances pinned to classical root keys that cannot be rotated without physical replacement, with no documented transition path.
- **Pass Criteria:** Honest separation of KEX readiness from authentication readiness in the supplier's inventory, plus a concrete, funded PKI/HSM/code-signing transition plan ahead of 2030.

---

### Question 4: VPN, WAN, and Site-to-Site Hybrid Key Exchange (RFC 9242 / RFC 9370)
- **Regulatory & Standard Anchor:** FINMA Guidance 05/2026 (HNDL protection across outsourced/network infrastructure); IETF RFC 9242 & RFC 9370 (IKEv2 multiple key exchanges); EU PQC Roadmap (2030 high-risk target).
- **Question to Put in Writing:** How are site-to-site VPNs, remote-access tunnels, database replication links, and backup transport channels protected against HNDL? If you rely on IPsec/IKEv2, have you implemented RFC 9242 and RFC 9370 with FIPS 203 ML-KEM, and does a tunnel fail closed or raise a high-severity alert if PQC negotiation fails?
- **Wire-Level / Documentary Proof to Demand:**
  - Sanitized IKEv2 security-association (`SA`) configuration and active tunnel status logs proving negotiated `IKE_INTERMEDIATE` + `ML-KEM` additional key exchange (or wire-level WireGuard/TLS 1.3 hybrid wrapper logs).
  - Test evidence showing that disabling ML-KEM on a test peer either blocks the tunnel or triggers an immediate SOC alert rather than silently falling back to classical DH.
- **Red-Flag Answers:**
  - "Our VPN uses AES-256-GCM IPsec, so it is already quantum-safe."
  - Relying on static, manually shared PSKs with no rotation policy or entropy audit while omitting RFC 9370 support.
  - Unmonitored "preferred" hybrid modes that silently downgrade on packet fragmentation.
- **Pass Criteria:** Active RFC 9370 hybrid IKEv2 (or equivalent hybrid TLS 1.3 transport) with verified fail-closed or alerted downgrade policy across all sensitive WAN and backup links.

---

### Question 5: Cryptographic Bill of Materials (CBOM) and Machine-Readable Inventory
- **Regulatory & Standard Anchor:** FINMA Guidance 05/2026 (cryptographic inventory covering internal systems and third-party suppliers); EU DORA ICT asset & third-party inventory mandates.
- **Question to Put in Writing:** Can you provide a current, versioned Cryptographic Bill of Materials (CBOM, e.g., CycloneDX CBOM format or structured inventory) listing every asymmetric algorithm, key size, certificate store, cryptographic library, HSM model, and sub-processor dependency used to process our institution's data?
- **Wire-Level / Documentary Proof to Demand:**
  - Machine-readable CBOM / SBOM export covering both first-party application code and third-party libraries (OpenSSL, BoringSSL, wolfSSL, Bouncy Castle, Go `crypto`, RustCrypto, HSM PKCS#11 modules).
  - Explicit refresh cadence (at minimum quarterly or per major release).
- **Red-Flag Answers:**
  - Providing only a generic SOC 2 or ISO 27001 certificate with no algorithm-level or library-level inventory.
  - "We do not track cryptographic libraries inside our third-party dependencies or sub-processors."
- **Pass Criteria:** Current, versioned CBOM mapping algorithms, key lengths, library versions, and sub-processor boundaries, updated on a defined schedule.

---

### Question 6: Cryptographic Library Versions, Assembly Paths, and FIPS 203/204 CVE Hygiene
- **Regulatory & Standard Anchor:** FINMA Circular 2023/1 (vulnerability & patch management); NIST FIPS 203/204 implementation assurance.
- **Question to Put in Writing:** Which exact cryptographic library versions and CPU SIMD/assembly implementations power your ML-KEM, ML-DSA, and hybrid combiners, and can you confirm in writing that your production builds are unaffected by or patched against `CVE-2026-10097` and `CVE-2026-6330` (wolfSSL ML-KEM ciphertext comparison), `CVE-2026-24850` (RustCrypto `ml-dsa` hint monotonicity), `CVE-2026-102824` (`russh` X25519 zero-point validation), and `KyberSlash` / `CVE-2024-36405`?
- **Wire-Level / Documentary Proof to Demand:**
  - SBOM excerpt with exact package versions (for example: OpenSSL `>= 3.5.x` / `4.1.0`, wolfSSL `>= 5.9.2`, RustCrypto `ml-dsa >= 0.1.0-rc.4`, `russh >= 0.63.0`, or equivalent audited FIPS 203/204 libraries).
  - Documented SLA for patching critical cryptographic CVEs and regression-testing against NIST ACVP / Wycheproof / RFC 10024 test vectors.
- **Red-Flag Answers:**
  - "We wrote our own optimized ML-KEM / ML-DSA implementation in-house," with no external constant-time audit or formal verification.
  - Inability to identify which cryptographic library version is compiled into shipped containers, appliances, or mobile SDKs.
- **Pass Criteria:** Audited, up-to-date mainstream cryptographic libraries with documented CVE tracking, ACVP vector testing, and binding patch SLAs.

---

### Question 7: Standards Compliance vs. QKD and Proprietary "Quantum" Claims
- **Regulatory & Standard Anchor:** NIST FIPS 203, 204, 205; ANSSI/BSI/NLNCSA/Swedish Armed Forces Joint QKD Position Paper (January 2024); UK NCSC & US NSA QKD guidance.
- **Question to Put in Writing:** Does your post-quantum architecture rely exclusively on publicly standardized algorithms (NIST FIPS 203/204/205, SP 800-208, IETF RFC 10024/9881/9370) paired with established classical primitives in hybrid mode, or does it incorporate proprietary algorithms, unstandardized "quantum-entropy" ciphers, or QKD hardware as a claimed substitute for PQC?
- **Wire-Level / Documentary Proof to Demand:**
  - Architectural specification naming exact NIST FIPS / IETF RFC numbers and OIDs for every cryptographic primitive in scope.
  - If QKD is offered as an optional physical-layer supplement, written confirmation that end-to-end standardized PQC remains mandatory and that QKD authentication does not rely solely on unrotated classical keys.
- **Red-Flag Answers:**
  - Claiming proprietary "unbreakable quantum encryption" or "quantum random number generator (QRNG) encryption" without NIST FIPS 203/204/205 key establishment and signatures.
  - Positioning point-to-point QKD hardware as a complete substitute for end-to-end PQC across WANs, cloud services, or remote clients.
- **Pass Criteria:** 100% reliance on peer-reviewed, publicly standardized algorithms (NIST / IETF / ISO) with zero proprietary black-box cryptography.

---

### Question 8: Data-at-Rest Longevity, Key-Wrapping Hierarchies, and Archival Exposure
- **Regulatory & Standard Anchor:** FINMA Guidance 05/2026 (data classification by confidentiality horizon & HNDL prioritization); Swiss statutory retention rules (e.g., 10-year commercial/banking record retention).
- **Question to Put in Writing:** For data at rest, database backups, key-wrapping envelopes (KMS / HSM wrap keys), and legally retained archives with confidentiality horizons of 10 years or longer, where are asymmetric keys used to wrap symmetric Data Encryption Keys (DEKs), and how are those asymmetric wrapping layers migrated to FIPS 203 ML-KEM or pure symmetric KEKs?
- **Wire-Level / Documentary Proof to Demand:**
  - Key-hierarchy diagram distinguishing symmetric AES-256-GCM / XTS data encryption from any RSA-OAEP or ECIES envelope-encryption / backup-key wrapping layer.
  - Re-wrapping or symmetric-KEK migration plan for long-lived archives and off-site backups.
- **Red-Flag Answers:**
  - "All stored files are encrypted with AES-256," while ignoring that backup DEKs or client-side vault keys are wrapped with RSA-2048 stored alongside the ciphertext.
  - No classification of data by confidentiality lifetime (`X + Y > Z`: retention horizon + migration time vs. CRQC arrival window).
- **Pass Criteria:** Zero unmitigated classical asymmetric key-wrapping around long-lived backups or archives, with documented symmetric-KEK or FIPS 203 envelope re-wrapping.

---

### Question 9: Exact Security Model for Any Claimed "Post-Quantum" Zero-Knowledge, Custody, or Distributed-Ledger Module
- **Regulatory & Standard Anchor:** FINMA Guidance 05/2026 (rigorous risk assessment of cryptographic assumptions); `CDHZ25` (ePrint `2025/2166`, EUROCRYPT 2026); `ethereum/soundcalc`.
- **Question to Put in Writing:** *(Applicable whenever a vendor supplies ZK proofs, digital-asset custody, MPC/threshold signing, or blockchain settlement.)* Do your security claims strictly separate classical Interactive Oracle Proof (IOP) soundness bits from proven Quantum Random Oracle Model (QROM) query bits (`log2 T_Q`), disclose all Proof-of-Work grinding bits and Merkle hash widths, and specify which elliptic-curve signatures or polynomial commitments (ECDSA, Ed25519, KZG, Groth16) remain quantum-vulnerable?
- **Wire-Level / Documentary Proof to Demand:**
  - Concrete parameter sheet citing an auditable calculator (such as `ethereum/soundcalc`) or peer-reviewed QROM reduction (`CDHZ25` Theorem 11.3), explicitly reporting: classical IOP bits, PoW grinding bits `g`, Merkle hash width `lambda_H`, and resulting QROM query bits.
  - For digital-asset custody / MPC wallets, explicit disclosure of whether public keys are exposed on-chain and what migration path exists for post-quantum signature schemes.
- **Red-Flag Answers:**
  - Labeling a hash-based proof system with 100b to 128b classical IOP soundness and a 248-bit or 256-bit hash as "128-bit post-quantum secure" (under `CDHZ25` Theorem 11.3, 128b classical IOP over a 256b hash proves 59.34b QROM query security; true provable Q-128 requires `>= 265.32b` classical IOP and `>= 398b` hash width).
  - Marketing an elliptic-curve MPC wallet (secp256k1 / Ed25519) as "quantum-safe" merely because its internal transport channel uses TLS 1.3.
- **Pass Criteria:** Transparent separation of classical vs. QROM security metrics, zero misleading conflation of transport encryption with on-chain signature security, and verifiable parameter scripts.

---

### Question 10: Contractual Crypto-Agility, Roadmap Milestones, and Audit Rights
- **Regulatory & Standard Anchor:** FINMA Guidance 05/2026 (mid-2027 roadmap expectation & third-party contract integration); FINMA Circular 2023/1 (outsourcing & resilience); EU DORA ICT third-party contractual provisions.
- **Question to Put in Writing:** Will you commit contractually to (a) delivering a dated PQC migration roadmap compatible with our institution's **mid-2027** FINMA Guidance 05/2026 and **end-2030** EU PQC milestones, (b) maintaining crypto-agility so algorithms and key sizes can be rotated via configuration or standard software updates without re-architecture, (c) notifying us within a defined SLA of any cryptographic downgrade or PQC library CVE, and (d) permitting periodic verification testing (including `pqc-check` / CBOM verification) against authorized endpoints?
- **Wire-Level / Documentary Proof to Demand:**
  - Executed contract schedule or Security Addendum incorporating dated milestones, CBOM delivery obligations, cryptographic CVE notification SLAs, and verification rights.
- **Red-Flag Answers:**
  - Refusing to incorporate PQC roadmap dates or CBOM delivery into binding service schedules ("best-efforts roadmap only, subject to change without notice").
  - Treating future FIPS 203/204/205 support as an unpriced future paid add-on rather than baseline security maintenance.
- **Pass Criteria:** Binding contractual milestones aligned with mid-2027 planning and pre-2030 transition, enforceable CBOM/CVE transparency, and standing authorization for periodic technical verification.

---

## Board & Procurement Scoring Rubric

When aggregating supplier responses for an executive risk committee or FINMA Guidance 05/2026 readiness pack, classify every critical third-party service into one of four transparent tiers:

| Tier | Required Evidence | Recommended Governance Action |
| :--- | :--- | :--- |
| **Tier A: Verified Full PQC** | `pqc-check` = `PASS` (RFC 10024 hybrid KEX + FIPS 204/205 auth), TLS 1.2 closed, current CBOM, patched FIPS libraries, contractual crypto-agility. | Approve; re-verify annually and after major releases. |
| **Tier B: Verified HNDL-Protected (Transition State)** | `pqc-check` = `PARTIAL` (RFC 10024 hybrid KEX live across ingress & origin/VPN, TLS 1.2 disabled on sensitive APIs, classical certs inventoried with pre-2030 PKI roadmap), current CBOM, patched libraries. | Acceptable interim posture for public WebPKI through 2027 to 2029; track PKI & code-signing milestones quarterly. |
| **Tier C: Half-Migrated / Open Downgrade** | Hybrid KEX on public edge only, TLS 1.2 still open on sensitive endpoints, unverified origin/VPN hops, or missing CBOM/CVE patch confirmation. | Conditional approval only with time-bound remediation SLA (<= 90 to 180 days) and risk-committee tracking. |
| **Tier D: Unverified Claim / Classical Exposure** | `pqc-check` = `FAIL` (classical KEX or legacy TLS 1.2), AES-256-only claims, proprietary/QKD detours, or refusal to provide CBOM and contractual milestones. | Escalate to CISO, General Counsel, and Operational Risk Committee; do not classify as PQC-ready in any FINMA 05/2026 or DORA filing. |
