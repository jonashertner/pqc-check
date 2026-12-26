# pqc-check

Zero-dependency Python 3 passive Post-Quantum Cryptography (PQC) TLS & X.509 auditor CLI built around OpenSSL 3.5+ / 4.1.0, accompanied by the **PQC-Washing Field Guide** and the **FINMA Guidance 05/2026 Vendor Verification Checklist**.

Live interactive guide: https://brave.new/pqc-guide

## What `pqc-check` Verifies

`pqc-check` separates three independent post-quantum security dimensions aligned with FINMA Guidance 05/2026 (9 July 2026), NIST FIPS 203/204/205, NIST IR 8547, RFC 10024, and RFC 9881:

1. **HNDL Key-Exchange Protection:** Detects standardized hybrid ML-KEM (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X448MLKEM1024`) vs obsolete Kyber drafts vs classical-only key exchange.
2. **Authentication Protection:** Inspects leaf and certificate chain public keys and signature algorithms (`ML-DSA`, `SLH-DSA` vs classical `RSA`/`ECDSA`).
3. **Downgrade Surface:** Checks whether an endpoint still accepts legacy TLS 1.2 or classical-only TLS 1.3 handshakes alongside PQC groups.

## Usage Notice

Run active TLS probes **only** against endpoints you own or are explicitly authorized to test. Offline certificate inspection (`--cert`) makes zero network connections.

## Quick Start

Requires Python 3.9+ (standard library only) and OpenSSL 3.5+ or 4.1.0 (`openssl` on `PATH` or Homebrew OpenSSL on macOS).

```bash
# Audit an authorized TLS endpoint (key exchange, cert chain, downgrade checks)
./pqc-check example.com:443

# Machine-readable JSON report
./pqc-check --json example.com:443

# Offline PEM certificate or chain inspection (zero network traffic)
./pqc-check --cert path/to/chain.pem

# Run the local 127.0.0.1 OpenSSL 4.1 end-to-end test suite (9 tests, zero external traffic)
python3 -W error test_pqc_check.py
```

## Repository Contents

| File | Description |
| :--- | :--- |
| `pqc_check.py` | Zero-dependency OpenSSL 3.5+/4.1 TLS & X.509 PQC verification CLI. |
| `pqc-check` | Portable executable CLI wrapper invoking `pqc_check.py`. |
| `test_pqc_check.py` | Local loopback (`127.0.0.1`) OpenSSL `s_server` end-to-end test suite (9 tests: TLS 1.2 RSA, TLS 1.3 X25519+RSA, TLS 1.3 X25519MLKEM768+RSA, TLS 1.3 X25519MLKEM768+ML-DSA-65, offline PEM, Kyber draft, zero orphan processes). |
| `PQC_WASHING_FIELD_GUIDE.md` | Field guide to spotting misleading PQC claims across TLS, zkVMs, and enterprise products. |
| `FINMA_05_2026_VENDOR_CHECKLIST.md` | Concrete vendor due-diligence checklist mapped to FINMA Guidance 05/2026. |
| `pqc-guide.html` / `styles.css` | Standalone static HTML edition of the PQC-Washing Field Guide. |

## Interactive Portals and Companion Repositories

- **PQC-Washing Field Guide Portal:** https://brave.new/pqc-guide
- **Proximity & QROM Verification Portal:** https://brave.new/proximity
- **Lean 4.36 QROM & Cramer-WHIR Formal Certificates:** https://github.com/jonashertner/soundcalc-qrom-lean
- **CI Soundness Gate & 12-zkVM Playbook:** https://github.com/jonashertner/soundness-gate
- **C11/NEON/Metal-4 Prover & 17 KiB WASM Verifier:** https://github.com/jonashertner/cramer-whir

## License

Released under the [MIT License](LICENSE).
