#!/usr/bin/env python3
"""pqc-check: Passive Post-Quantum TLS & X.509 Verification CLI.

Zero-dependency Python 3 wrapper around OpenSSL 3.5+ / 4.1.0 for passive,
browser-equivalent TLS handshakes and local PEM certificate chain inspection.

Distinguishes three independent post-quantum security dimensions aligned with
FINMA Guidance 05/2026 (9 July 2026), NIST FIPS 203/204/205, NIST IR 8547,
RFC 10024, and RFC 9881:
  1. HNDL Key-Exchange Protection (confidentiality against Harvest-Now-Decrypt-Later)
  2. Authentication Protection (leaf and chain public-key & signature algorithms)
  3. Downgrade Surface (legacy TLS 1.2 and classical-only TLS 1.3 acceptance)

Usage notice: Run network probes only against endpoints you own or are
explicitly authorized to test.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple


VERSION = "1.0.0"

PREFERRED_PQC_GROUPS = [
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "X448MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
]

CLASSICAL_GROUPS = [
    "X25519",
    "secp256r1",
    "secp384r1",
    "X448",
    "secp521r1",
]

HYBRID_PQC_GROUP_SET = {
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "x448mlkem1024",
    "curvesm2mlkem768",
}

PURE_PQC_GROUP_SET = {
    "mlkem512",
    "mlkem768",
    "mlkem1024",
    "ml-kem-512",
    "ml-kem-768",
    "ml-kem-1024",
}

OBSOLETE_DRAFT_TOKENS = (
    "kyber",
    "draft00",
    "0x6399",
    "0xfe31",
    "0xfe32",
    "frodo",
    "sike",
    "ntru",
    "bikel",
)

PQC_SIG_PREFIXES = (
    "ml-dsa",
    "mldsa",
    "slh-dsa",
    "slhdsa",
    "id-ml-dsa",
    "id-slh-dsa",
    "xmss",
    "lms",
    "fn-dsa",
    "falcon",
)


class PqcCheckError(RuntimeError):
    """Raised on OpenSSL version, connection, or input errors."""


@dataclasses.dataclass
class OpenSSLInfo:
    path: str
    version_text: str
    version_tuple: Tuple[int, int, int]
    supported_groups: List[str]
    has_pqc_groups: bool


@dataclasses.dataclass
class CertInfo:
    index: int
    subject: str
    issuer: str
    not_before: str
    not_after: str
    public_key_algorithm: str
    public_key_detail: str
    signature_algorithm: str
    key_classification: str
    sig_classification: str
    standard_ref: str
    is_self_signed: bool


@dataclasses.dataclass
class HandshakeResult:
    connected: bool
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    kex_group: Optional[str] = None
    kex_classification: str = "UNKNOWN"
    kex_standard_ref: str = "None"
    peer_sig_type: Optional[str] = None
    peer_sig_digest: Optional[str] = None
    server_pubkey_bits: Optional[int] = None
    verify_code: Optional[int] = None
    verify_message: Optional[str] = None
    handshake_bytes_read: Optional[int] = None
    handshake_bytes_written: Optional[int] = None
    certificates: List[CertInfo] = dataclasses.field(default_factory=list)
    error: Optional[str] = None


def parse_openssl_version(version_output: str) -> Tuple[Optional[Tuple[int, int, int]], bool]:
    """Return ((major, minor, patch), is_libressl) from `openssl version`."""
    text = version_output.strip()
    is_libressl = "libressl" in text.lower()
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", text)
    if not m:
        return None, is_libressl
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))), is_libressl


def probe_openssl_binary(path: str) -> Optional[OpenSSLInfo]:
    """Inspect a candidate openssl binary for version and PQC TLS group support."""
    if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
        return None
    try:
        ver_proc = subprocess.run(
            [path, "version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if ver_proc.returncode != 0:
        return None
    version_text = ver_proc.stdout.strip()
    ver_tuple, is_libressl = parse_openssl_version(version_text)
    if is_libressl or ver_tuple is None:
        return OpenSSLInfo(
            path=path,
            version_text=version_text,
            version_tuple=(0, 0, 0),
            supported_groups=[],
            has_pqc_groups=False,
        )

    groups: List[str] = []
    try:
        grp_proc = subprocess.run(
            [path, "list", "-tls-groups"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if grp_proc.returncode == 0:
            raw = grp_proc.stdout.strip()
            for token in re.split(r"[:\s,]+", raw):
                tok = token.strip()
                if tok:
                    groups.append(tok)
    except (OSError, subprocess.SubprocessError):
        groups = []

    lower_groups = {g.lower() for g in groups}
    has_pqc = bool(lower_groups & (HYBRID_PQC_GROUP_SET | PURE_PQC_GROUP_SET))
    return OpenSSLInfo(
        path=path,
        version_text=version_text,
        version_tuple=ver_tuple,
        supported_groups=groups,
        has_pqc_groups=has_pqc,
    )


def find_openssl(explicit_path: Optional[str] = None) -> OpenSSLInfo:
    """Locate an OpenSSL 3.5+ / 4.x binary with native ML-KEM and ML-DSA support."""
    candidates: List[str] = []
    if explicit_path:
        candidates.append(explicit_path)
    else:
        env_path = os.environ.get("PQC_CHECK_OPENSSL")
        if env_path:
            candidates.append(env_path)
        for p in (
            "/opt/homebrew/bin/openssl",
            "/opt/homebrew/opt/openssl@4/bin/openssl",
            "/opt/homebrew/opt/openssl@3.5/bin/openssl",
            "/usr/local/bin/openssl",
            shutil.which("openssl") or "",
            "/usr/bin/openssl",
        ):
            if p and p not in candidates:
                candidates.append(p)

    inspected: List[OpenSSLInfo] = []
    for path in candidates:
        info = probe_openssl_binary(path)
        if info is not None:
            inspected.append(info)

    valid = [i for i in inspected if i.version_tuple >= (3, 5, 0) and i.has_pqc_groups]
    if valid:
        valid.sort(key=lambda i: i.version_tuple, reverse=True)
        return valid[0]

    if inspected:
        best = inspected[0]
        raise PqcCheckError(
            "OpenSSL 3.5+ with native FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) support is required.\n"
            f"Detected binary: {best.path} ({best.version_text})\n"
            "Remediation: install OpenSSL 3.5 LTS or OpenSSL 4.1+ (e.g. `brew install openssl@4` on macOS) "
            "or pass `--openssl /path/to/openssl`."
        )
    raise PqcCheckError(
        "No usable `openssl` executable was found. Install OpenSSL 3.5+ / 4.1+ and retry."
    )


def classify_kex_group(group: Optional[str], cipher: Optional[str], protocol: Optional[str]) -> Tuple[str, str]:
    """Classify negotiated key-exchange mechanism into PQC/hybrid/draft/classical."""
    if group:
        norm = re.sub(r"[\s_]+", "", group.strip().lower())
        if any(tok in norm for tok in OBSOLETE_DRAFT_TOKENS):
            return "OBSOLETE_DRAFT_PQC", "Non-standard pre-FIPS draft (obsolete Kyber/experimental)"
        if norm in HYBRID_PQC_GROUP_SET:
            return "HYBRID_PQC", "RFC 10024 / NIST FIPS 203 Hybrid PQ/T"
        if norm in PURE_PQC_GROUP_SET:
            return "PURE_PQC", "NIST FIPS 203 Pure ML-KEM"
        if "mlkem" in norm or "ml-kem" in norm:
            if any(c in norm for c in ("x25519", "x448", "secp", "p256", "p384", "sm2")):
                return "HYBRID_PQC", "Hybrid PQ/T ML-KEM (NIST FIPS 203)"
            return "PURE_PQC", "Pure ML-KEM (NIST FIPS 203)"
        return "CLASSICAL_PFS", "Classical ECDHE/FFDHE (vulnerable to Shor's algorithm)"

    if cipher:
        c_up = cipher.upper()
        if "ECDHE" in c_up or "DHE" in c_up:
            return "CLASSICAL_PFS", "Classical ECDHE/DHE (vulnerable to Shor's algorithm)"
        if protocol and protocol.startswith("TLSv1.2"):
            return "CLASSICAL_NO_PFS", "Static RSA / Non-PFS key transport (classical & quantum vulnerable)"
    return "UNKNOWN", "Unable to determine negotiated key exchange"


def classify_cert_algorithm(alg_text: str) -> Tuple[str, str]:
    """Classify certificate public-key or signature algorithm."""
    norm = alg_text.strip().lower()
    if not norm:
        return "UNKNOWN", "Unknown"

    has_pqc = any(p in norm for p in PQC_SIG_PREFIXES)
    has_classical = any(
        c in norm for c in ("rsa", "ecdsa", "id-ecpublickey", "ed25519", "ed448", "dsaencryption")
    )

    if has_pqc and (has_classical or "composite" in norm):
        return "HYBRID_PQC", "Composite / Hybrid PQC + Classical"
    if "ml-dsa-44" in norm or "mldsa44" in norm:
        return "PQC_STANDARD", "NIST FIPS 204 / RFC 9881 (ML-DSA-44, Category 2)"
    if "ml-dsa-65" in norm or "mldsa65" in norm:
        return "PQC_STANDARD", "NIST FIPS 204 / RFC 9881 (ML-DSA-65, Category 3)"
    if "ml-dsa-87" in norm or "mldsa87" in norm:
        return "PQC_STANDARD", "NIST FIPS 204 / RFC 9881 (ML-DSA-87, Category 5)"
    if "ml-dsa" in norm or "mldsa" in norm:
        return "PQC_STANDARD", "NIST FIPS 204 / RFC 9881 (ML-DSA)"
    if "slh-dsa" in norm or "slhdsa" in norm:
        return "PQC_STANDARD", "NIST FIPS 205 (SLH-DSA)"
    if "xmss" in norm or "lms" in norm:
        return "PQC_STANDARD", "NIST SP 800-208 (Stateful Hash-Based)"
    if any(tok in norm for tok in ("dilithium", "sphincs")):
        return "OBSOLETE_DRAFT_PQC", "Pre-standardization draft PQC signature"
    if "rsa" in norm:
        return "CLASSICAL", "Classical RSA (vulnerable to Shor's algorithm)"
    if "ec" in norm or "ed25519" in norm or "ed448" in norm:
        return "CLASSICAL", "Classical Elliptic Curve (vulnerable to Shor's algorithm)"
    if "dsa" in norm:
        return "CLASSICAL", "Classical DSA (vulnerable to Shor's algorithm)"
    return "UNKNOWN", "Unclassified algorithm"


def parse_pem_certificate(openssl_path: str, pem_text: str, index: int) -> CertInfo:
    """Inspect a single PEM certificate using `openssl x509 -noout -text`."""
    proc = subprocess.run(
        [openssl_path, "x509", "-noout", "-text"],
        input=pem_text,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0:
        raise PqcCheckError(f"Failed to parse PEM certificate #{index}: {proc.stderr.strip()}")
    out = proc.stdout

    def grab(pattern: str) -> str:
        m = re.search(pattern, out, re.MULTILINE)
        return m.group(1).strip() if m else ""

    subject = grab(r"^\s*Subject:\s*(.+)$")
    issuer = grab(r"^\s*Issuer:\s*(.+)$")
    not_before = grab(r"^\s*Not Before\s*:\s*(.+)$")
    not_after = grab(r"^\s*Not After\s*:\s*(.+)$")
    pub_alg = grab(r"^\s*Public Key Algorithm:\s*(.+)$")
    sig_alg = grab(r"^\s*Signature Algorithm:\s*(.+)$")

    detail_parts: List[str] = []
    rsa_bits = grab(r"Public-Key:\s*\((\d+\s*bit)\)")
    if rsa_bits:
        detail_parts.append(rsa_bits)
    asn1_oid = grab(r"^\s*ASN1 OID:\s*(.+)$")
    if asn1_oid:
        detail_parts.append(asn1_oid)
    nist_curve = grab(r"^\s*NIST CURVE:\s*(.+)$")
    if nist_curve:
        detail_parts.append(nist_curve)
    if not detail_parts and pub_alg:
        norm_p = pub_alg.lower()
        if "ml-dsa-44" in norm_p:
            detail_parts.append("FIPS 204 Cat 2, 1,312 B pubkey")
        elif "ml-dsa-65" in norm_p:
            detail_parts.append("FIPS 204 Cat 3, 1,952 B pubkey")
        elif "ml-dsa-87" in norm_p:
            detail_parts.append("FIPS 204 Cat 5, 2,592 B pubkey")
        elif "slh-dsa" in norm_p:
            detail_parts.append("FIPS 205 hash-based")
        else:
            detail_parts.append(pub_alg)

    key_cls, key_std = classify_cert_algorithm(pub_alg)
    sig_cls, sig_std = classify_cert_algorithm(sig_alg)
    std_ref = key_std if key_cls != "CLASSICAL" else sig_std

    return CertInfo(
        index=index,
        subject=subject or "(unknown)",
        issuer=issuer or "(unknown)",
        not_before=not_before or "(unknown)",
        not_after=not_after or "(unknown)",
        public_key_algorithm=pub_alg or "(unknown)",
        public_key_detail=", ".join(detail_parts) or pub_alg or "(unknown)",
        signature_algorithm=sig_alg or "(unknown)",
        key_classification=key_cls,
        sig_classification=sig_cls,
        standard_ref=std_ref,
        is_self_signed=(bool(subject) and subject == issuer),
    )


def extract_pem_blocks(text: str) -> List[str]:
    """Extract all PEM CERTIFICATE blocks in order."""
    return re.findall(
        r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        text,
        flags=re.DOTALL,
    )


def build_group_offer(openssl_info: OpenSSLInfo) -> str:
    """Build a browser-equivalent TLS group offer supported by the local OpenSSL."""
    avail_by_lower = {g.lower(): g for g in openssl_info.supported_groups}
    chosen: List[str] = []
    for g in PREFERRED_PQC_GROUPS + CLASSICAL_GROUPS:
        actual = avail_by_lower.get(g.lower())
        if actual and actual not in chosen:
            chosen.append(actual)
    return ":".join(chosen) if chosen else "X25519MLKEM768:X25519:secp256r1"


def parse_s_client_output(
    openssl_path: str, stdout: str, stderr: str
) -> HandshakeResult:
    """Parse `openssl s_client -showcerts` output into structured fields."""
    combined = stdout + "\n" + stderr

    protocol = None
    cipher = None
    m_new = re.search(r"^New,\s*([^,]+),\s*Cipher is\s+(.+)$", stdout, re.MULTILINE)
    if m_new:
        protocol = m_new.group(1).strip()
        cipher = m_new.group(2).strip()
    if not protocol:
        m_proto = re.search(r"^\s*Protocol\s*:\s*(.+)$", stdout, re.MULTILINE)
        if m_proto:
            protocol = m_proto.group(1).strip()
    if not cipher:
        m_ciph = re.search(r"^\s*Cipher\s*:\s*(.+)$", stdout, re.MULTILINE)
        if m_ciph:
            cipher = m_ciph.group(1).strip()

    if not protocol or cipher in (None, "(NONE)", "0000"):
        err_lines = [
            ln.strip()
            for ln in stderr.splitlines()
            if ln.strip() and not ln.strip().startswith("Connecting to")
        ]
        err_msg = "; ".join(err_lines[:3]) if err_lines else "TLS handshake failed"
        return HandshakeResult(connected=False, error=err_msg)

    kex_group = None
    m_tls13_grp = re.search(r"^Negotiated TLS1\.3 group:\s*(.+)$", stdout, re.MULTILINE)
    if m_tls13_grp:
        kex_group = m_tls13_grp.group(1).strip()
    else:
        m_tmp = re.search(r"^(?:Peer|Server) Temp Key:\s*(.+)$", stdout, re.MULTILINE)
        if m_tmp:
            raw_tmp = m_tmp.group(1).strip()
            parts = [p.strip() for p in raw_tmp.split(",")]
            if parts[0].upper() == "ECDH" and len(parts) >= 2:
                kex_group = parts[1]
            else:
                kex_group = parts[0]

    peer_sig_type = None
    m_sig = re.search(r"^Peer signature type:\s*(.+)$", stdout, re.MULTILINE)
    if m_sig:
        peer_sig_type = m_sig.group(1).strip()

    peer_sig_digest = None
    m_dig = re.search(r"^Peer signing digest:\s*(.+)$", stdout, re.MULTILINE)
    if m_dig:
        peer_sig_digest = m_dig.group(1).strip()

    server_pubkey_bits = None
    m_bits = re.search(r"^Server public key is\s+(\d+)\s+bit", stdout, re.MULTILINE)
    if m_bits:
        server_pubkey_bits = int(m_bits.group(1))

    verify_code = None
    verify_message = None
    m_ver = re.search(r"^\s*Verify return code:\s*(\d+)\s*\((.+)\)\s*$", stdout, re.MULTILINE)
    if m_ver:
        verify_code = int(m_ver.group(1))
        verify_message = m_ver.group(2).strip()

    hs_read = None
    hs_written = None
    m_bytes = re.search(
        r"SSL handshake has read\s+(\d+)\s+bytes and written\s+(\d+)\s+bytes",
        stdout,
    )
    if m_bytes:
        hs_read = int(m_bytes.group(1))
        hs_written = int(m_bytes.group(2))

    certs: List[CertInfo] = []
    for idx, pem in enumerate(extract_pem_blocks(stdout)):
        certs.append(parse_pem_certificate(openssl_path, pem, idx))

    kex_cls, kex_std = classify_kex_group(kex_group, cipher, protocol)
    return HandshakeResult(
        connected=True,
        protocol=protocol,
        cipher=cipher,
        kex_group=kex_group,
        kex_classification=kex_cls,
        kex_standard_ref=kex_std,
        peer_sig_type=peer_sig_type,
        peer_sig_digest=peer_sig_digest,
        server_pubkey_bits=server_pubkey_bits,
        verify_code=verify_code,
        verify_message=verify_message,
        handshake_bytes_read=hs_read,
        handshake_bytes_written=hs_written,
        certificates=certs,
    )


def run_s_client_handshake(
    openssl_info: OpenSSLInfo,
    host: str,
    port: int,
    sni: str,
    extra_args: List[str],
    cafile: Optional[str] = None,
    timeout: float = 8.0,
) -> HandshakeResult:
    """Execute one passive TLS handshake via `openssl s_client`."""
    cmd = [
        openssl_info.path,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        sni,
        "-showcerts",
    ]
    if cafile:
        cmd.extend(["-CAfile", cafile])
    cmd.extend(extra_args)

    try:
        proc = subprocess.run(
            cmd,
            input="Q\n",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return HandshakeResult(connected=False, error=f"Connection timed out after {timeout:.1f}s")
    except OSError as exc:
        return HandshakeResult(connected=False, error=str(exc))

    return parse_s_client_output(openssl_info.path, proc.stdout, proc.stderr)


def parse_target(target: str) -> Tuple[str, int]:
    """Parse `host`, `host:port`, `[ipv6]:port`, or `https://host[:port]/...`."""
    cleaned = target.strip()
    cleaned = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.split("/", 1)[0]
    if cleaned.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", cleaned)
        if not m:
            raise PqcCheckError(f"Invalid IPv6 target: {target}")
        return m.group(1), int(m.group(2) or 443)
    if ":" in cleaned:
        host, port_s = cleaned.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError as exc:
            raise PqcCheckError(f"Invalid port in target: {target}") from exc
        if not (1 <= port <= 65535):
            raise PqcCheckError(f"Port out of range (1..65535): {port}")
        return host, port
    return cleaned, 443


def assess_endpoint(
    openssl_info: OpenSSLInfo,
    host: str,
    port: int,
    sni: Optional[str] = None,
    cafile: Optional[str] = None,
    timeout: float = 8.0,
    check_downgrade: bool = True,
) -> Dict[str, Any]:
    """Perform passive TLS verification and return complete structured report."""
    effective_sni = sni or host
    group_offer = build_group_offer(openssl_info)
    primary = run_s_client_handshake(
        openssl_info=openssl_info,
        host=host,
        port=port,
        sni=effective_sni,
        extra_args=["-groups", group_offer],
        cafile=cafile,
        timeout=timeout,
    )

    if not primary.connected:
        raise PqcCheckError(f"Could not complete TLS handshake with {host}:{port}: {primary.error}")

    downgrade: Dict[str, Any] = {
        "tested": check_downgrade,
        "accepts_tls12": None,
        "tls12_cipher": None,
        "accepts_classical_tls13": None,
        "classical_tls13_group": None,
        "surface_status": "NOT_TESTED",
    }

    if check_downgrade:
        if primary.protocol == "TLSv1.2":
            downgrade["accepts_tls12"] = True
            downgrade["tls12_cipher"] = primary.cipher
            downgrade["accepts_classical_tls13"] = False
            downgrade["surface_status"] = "TLS12_DOWNGRADE_OPEN"
        else:
            t12 = run_s_client_handshake(
                openssl_info=openssl_info,
                host=host,
                port=port,
                sni=effective_sni,
                extra_args=["-tls1_2"],
                cafile=cafile,
                timeout=timeout,
            )
            downgrade["accepts_tls12"] = t12.connected and (t12.protocol == "TLSv1.2")
            downgrade["tls12_cipher"] = t12.cipher if downgrade["accepts_tls12"] else None

            c13 = run_s_client_handshake(
                openssl_info=openssl_info,
                host=host,
                port=port,
                sni=effective_sni,
                extra_args=["-tls1_3", "-groups", "X25519:secp256r1:secp384r1"],
                cafile=cafile,
                timeout=timeout,
            )
            downgrade["accepts_classical_tls13"] = c13.connected and (c13.protocol == "TLSv1.3")
            downgrade["classical_tls13_group"] = c13.kex_group if downgrade["accepts_classical_tls13"] else None

            if downgrade["accepts_tls12"]:
                downgrade["surface_status"] = "TLS12_DOWNGRADE_OPEN"
            elif downgrade["accepts_classical_tls13"]:
                downgrade["surface_status"] = "CLASSICAL_TLS13_FALLBACK_ONLY"
            else:
                downgrade["surface_status"] = "STRICT_PQC_ONLY"

    # Evaluate leaf and full chain authentication
    leaf = primary.certificates[0] if primary.certificates else None
    leaf_key_cls = leaf.key_classification if leaf else "UNKNOWN"
    leaf_sig_cls = leaf.sig_classification if leaf else "UNKNOWN"
    handshake_sig_cls, handshake_sig_std = classify_cert_algorithm(primary.peer_sig_type or "")

    chain_all_pqc = bool(primary.certificates) and all(
        c.key_classification in ("PQC_STANDARD", "HYBRID_PQC")
        and c.sig_classification in ("PQC_STANDARD", "HYBRID_PQC")
        for c in primary.certificates
    )
    leaf_is_pqc = leaf_key_cls in ("PQC_STANDARD", "HYBRID_PQC") and handshake_sig_cls in (
        "PQC_STANDARD",
        "HYBRID_PQC",
    )

    if chain_all_pqc and leaf_is_pqc:
        auth_status = "PQC_VERIFIED_CHAIN"
    elif leaf_is_pqc:
        auth_status = "PQC_LEAF_CLASSICAL_CHAIN"
    else:
        auth_status = "CLASSICAL_AUTH_ONLY"

    # Evaluate HNDL key-exchange protection
    if primary.protocol == "TLSv1.3" and primary.kex_classification == "HYBRID_PQC":
        hndl_status = "PROTECTED_HYBRID_FIPS203"
    elif primary.protocol == "TLSv1.3" and primary.kex_classification == "PURE_PQC":
        hndl_status = "PROTECTED_PURE_FIPS203"
    elif primary.kex_classification == "OBSOLETE_DRAFT_PQC":
        hndl_status = "UNPROTECTED_OBSOLETE_DRAFT"
    else:
        hndl_status = "UNPROTECTED_CLASSICAL"

    # Overall classification
    is_legacy_tls = (primary.protocol or "") != "TLSv1.3"
    if is_legacy_tls:
        verdict = "FAIL"
        verdict_code = 2
        verdict_summary = f"Legacy {primary.protocol} + Classical KEX + Classical Cert"
    elif hndl_status in ("PROTECTED_HYBRID_FIPS203", "PROTECTED_PURE_FIPS203"):
        kex_tag = "Hybrid PQC KEX" if hndl_status == "PROTECTED_HYBRID_FIPS203" else "Pure PQC KEX"
        if auth_status == "PQC_VERIFIED_CHAIN":
            cert_alg_label = leaf.public_key_algorithm if leaf else (primary.peer_sig_type or "PQC")
            if downgrade["accepts_tls12"]:
                verdict = "PARTIAL"
                verdict_code = 1
                verdict_summary = f"{kex_tag} + FIPS 204/205 {cert_alg_label} Auth, TLS 1.2 Downgrade Open"
            else:
                verdict = "PASS"
                verdict_code = 0
                verdict_summary = f"{kex_tag} + FIPS 204/205 {cert_alg_label} Auth"
        elif auth_status == "PQC_LEAF_CLASSICAL_CHAIN":
            verdict = "PARTIAL"
            verdict_code = 1
            verdict_summary = f"{kex_tag} + PQC Leaf, Classical Intermediate/Root Chain"
        else:
            verdict = "PARTIAL"
            verdict_code = 1
            cert_alg_label = leaf.public_key_algorithm if leaf else "Classical"
            if "rsa" in cert_alg_label.lower():
                cert_short = "Classical RSA Auth"
            elif "ec" in cert_alg_label.lower():
                cert_short = "Classical ECDSA Auth"
            else:
                cert_short = f"Classical {cert_alg_label} Auth"
            verdict_summary = f"{kex_tag}, {cert_short}"
    elif hndl_status == "UNPROTECTED_OBSOLETE_DRAFT":
        verdict = "FAIL"
        verdict_code = 2
        verdict_summary = f"Obsolete Draft KEX ({primary.kex_group}) + Non-FIPS 203"
    else:
        verdict = "FAIL"
        verdict_code = 2
        verdict_summary = "Classical KEX + Classical Cert"

    # FINMA Guidance 05/2026 evidence summary
    finma_notes: List[str] = []
    if hndl_status == "PROTECTED_HYBRID_FIPS203":
        finma_notes.append(
            f"HNDL confidentiality: Negotiated {primary.kex_group} (RFC 10024 / NIST FIPS 203) "
            "protects recorded TLS 1.3 session transcripts against retrospective quantum decryption."
        )
    elif hndl_status == "PROTECTED_PURE_FIPS203":
        finma_notes.append(
            f"HNDL confidentiality: Negotiated pure FIPS 203 {primary.kex_group}. Note that European "
            "supervisory guidance (BSI/ANSSI) recommends PQ/T hybrid groups during the transition period."
        )
    elif hndl_status == "UNPROTECTED_OBSOLETE_DRAFT":
        finma_notes.append(
            f"HNDL confidentiality: Negotiated pre-standardization draft group ({primary.kex_group}). "
            "Upgrade to finalized FIPS 203 / RFC 10024 (X25519MLKEM768 or SecP256r1MLKEM768)."
        )
    else:
        finma_notes.append(
            f"HNDL confidentiality: NOT PROTECTED ({primary.protocol}, KEX={primary.kex_group or primary.cipher}). "
            "Recorded traffic is exposed to Harvest-Now-Decrypt-Later under FINMA Guidance 05/2026."
        )

    if auth_status == "PQC_VERIFIED_CHAIN":
        finma_notes.append(
            f"Authentication: Leaf and presented chain use standardized PQC signatures "
            f"({leaf.public_key_algorithm if leaf else primary.peer_sig_type}, handshake={primary.peer_sig_type})."
        )
    elif auth_status == "PQC_LEAF_CLASSICAL_CHAIN":
        finma_notes.append(
            "Authentication: Leaf uses PQC, but at least one intermediate/root certificate in the presented "
            "chain remains classical. Track CA chain migration under NIST IR 8547 (2030/2035)."
        )
    else:
        finma_notes.append(
            f"Authentication: Classical certificate ({leaf.public_key_algorithm if leaf else 'unknown'}, "
            f"{leaf.public_key_detail if leaf else ''}). Acceptable for short-lived public WebPKI while "
            "CA PQC chains mature, but document in your FINMA 05/2026 cryptographic inventory and roadmap (due mid-2027)."
        )

    if downgrade["surface_status"] == "TLS12_DOWNGRADE_OPEN":
        finma_notes.append(
            "Downgrade surface: Server STILL ACCEPTS legacy TLS 1.2 (which cannot negotiate ML-KEM). "
            "Disable TLS 1.2 on sensitive financial endpoints to eliminate HNDL fallback exposure."
        )
    elif downgrade["surface_status"] == "CLASSICAL_TLS13_FALLBACK_ONLY":
        finma_notes.append(
            f"Downgrade surface: TLS 1.2 rejected; classical TLS 1.3 ({downgrade['classical_tls13_group']}) "
            "still accepted for client interoperability. Consider enforcing PQC-only on closed B2B/API links."
        )
    elif downgrade["surface_status"] == "STRICT_PQC_ONLY":
        finma_notes.append(
            "Downgrade surface: Strict PQC-only TLS 1.3 enforced (both TLS 1.2 and classical-only TLS 1.3 rejected)."
        )

    if primary.verify_code != 0:
        finma_notes.append(
            f"Chain trust verification warning: OpenSSL verify code {primary.verify_code} ({primary.verify_message}). "
            "Confirm trust store / custom CA bundle if testing internal PKI."
        )

    return {
        "tool": "pqc-check",
        "tool_version": VERSION,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "tls_endpoint",
        "openssl": {
            "path": openssl_info.path,
            "version": openssl_info.version_text,
        },
        "target": {
            "host": host,
            "port": port,
            "sni": effective_sni,
            "offered_groups": group_offer,
        },
        "verdict": verdict,
        "verdict_code": verdict_code,
        "verdict_summary": verdict_summary,
        "handshake": {
            "protocol": primary.protocol,
            "cipher": primary.cipher,
            "kex_group": primary.kex_group,
            "kex_classification": primary.kex_classification,
            "kex_standard_ref": primary.kex_standard_ref,
            "peer_sig_type": primary.peer_sig_type,
            "peer_sig_digest": primary.peer_sig_digest,
            "peer_sig_classification": handshake_sig_cls,
            "peer_sig_standard_ref": handshake_sig_std,
            "server_pubkey_bits": primary.server_pubkey_bits,
            "verify_code": primary.verify_code,
            "verify_message": primary.verify_message,
            "chain_verified": (primary.verify_code == 0),
            "bytes_read": primary.handshake_bytes_read,
            "bytes_written": primary.handshake_bytes_written,
        },
        "certificates": [dataclasses.asdict(c) for c in primary.certificates],
        "downgrade": downgrade,
        "finma_05_2026_evidence": {
            "reference": "FINMA Guidance 05/2026 (9 July 2026) / NIST FIPS 203, 204, 205 / NIST IR 8547 / RFC 10024",
            "hndl_key_exchange_protection": hndl_status,
            "authentication_protection": auth_status,
            "downgrade_surface": downgrade["surface_status"],
            "notes": finma_notes,
            "authorization_notice": "Passive handshake verification; run only against authorized endpoints.",
        },
    }


def inspect_local_cert_file(openssl_info: OpenSSLInfo, cert_path: str) -> Dict[str, Any]:
    """Inspect a local PEM certificate or chain file without network traffic."""
    if not os.path.isfile(cert_path):
        raise PqcCheckError(f"Certificate file not found: {cert_path}")
    with open(cert_path, "r", encoding="utf-8") as fh:
        raw = fh.read()
    blocks = extract_pem_blocks(raw)
    if not blocks:
        raise PqcCheckError(f"No PEM CERTIFICATE blocks found in {cert_path}")
    certs = [parse_pem_certificate(openssl_info.path, b, i) for i, b in enumerate(blocks)]
    all_pqc = all(
        c.key_classification in ("PQC_STANDARD", "HYBRID_PQC")
        and c.sig_classification in ("PQC_STANDARD", "HYBRID_PQC")
        for c in certs
    )
    leaf_pqc = certs[0].key_classification in ("PQC_STANDARD", "HYBRID_PQC")
    if all_pqc:
        verdict = "PASS"
        verdict_code = 0
        summary = f"PQC Certificate Chain ({certs[0].public_key_algorithm})"
        auth_status = "PQC_VERIFIED_CHAIN"
    elif leaf_pqc:
        verdict = "PARTIAL"
        verdict_code = 1
        summary = f"PQC Leaf ({certs[0].public_key_algorithm}), Classical Chain Issuer"
        auth_status = "PQC_LEAF_CLASSICAL_CHAIN"
    else:
        verdict = "FAIL"
        verdict_code = 2
        summary = f"Classical Certificate ({certs[0].public_key_algorithm}, {certs[0].public_key_detail})"
        auth_status = "CLASSICAL_AUTH_ONLY"

    return {
        "tool": "pqc-check",
        "tool_version": VERSION,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "local_pem_cert",
        "openssl": {
            "path": openssl_info.path,
            "version": openssl_info.version_text,
        },
        "source_file": os.path.abspath(cert_path),
        "verdict": verdict,
        "verdict_code": verdict_code,
        "verdict_summary": summary,
        "certificates": [dataclasses.asdict(c) for c in certs],
        "finma_05_2026_evidence": {
            "reference": "FINMA Guidance 05/2026 (9 July 2026) Cryptographic Inventory / NIST FIPS 204, 205 / RFC 9881",
            "hndl_key_exchange_protection": "NOT_APPLICABLE_STATIC_CERT",
            "authentication_protection": auth_status,
            "downgrade_surface": "NOT_APPLICABLE_STATIC_CERT",
            "notes": [
                f"Inspected {len(certs)} PEM certificate(s) offline with zero network traffic.",
                f"Leaf public key: {certs[0].public_key_algorithm} ({certs[0].public_key_detail}); "
                f"signature: {certs[0].signature_algorithm}.",
            ],
        },
    }


def format_terminal_report(report: Dict[str, Any]) -> str:
    """Render a clean, austere, monochrome-safe terminal scorecard."""
    lines: List[str] = []
    bar = "=" * 74
    sub = "-" * 74
    lines.append(bar)
    lines.append(f"pqc-check v{report['tool_version']} | Passive Post-Quantum TLS & X.509 Verifier")
    lines.append(f"OpenSSL : {report['openssl']['version']}")
    lines.append(f"Time UTC: {report['timestamp_utc']}")
    if report["mode"] == "tls_endpoint":
        t = report["target"]
        lines.append(f"Target  : {t['host']}:{t['port']} (SNI: {t['sni']})")
    else:
        lines.append(f"CertFile: {report['source_file']}")
    lines.append(sub)
    lines.append(f"VERDICT : [{report['verdict']}] {report['verdict_summary']}")
    lines.append(sub)

    if report["mode"] == "tls_endpoint":
        hs = report["handshake"]
        lines.append("1. TLS HANDSHAKE & KEY EXCHANGE (HNDL PROTECTION)")
        lines.append(f"   Protocol       : {hs['protocol']}")
        lines.append(f"   Cipher Suite   : {hs['cipher']}")
        lines.append(f"   Negotiated KEX : {hs['kex_group'] or '(none / static)'} [{hs['kex_classification']}]")
        lines.append(f"   Standard Ref   : {hs['kex_standard_ref']}")
        lines.append(
            f"   Handshake Size : read {hs['bytes_read']} B / written {hs['bytes_written']} B"
        )
        lines.append("")
        lines.append("2. SERVER AUTHENTICATION & CERTIFICATE CHAIN")
        lines.append(
            f"   Handshake Sig  : {hs['peer_sig_type'] or '(unknown)'} "
            f"[{hs['peer_sig_classification']}]"
        )
        lines.append(
            f"   Chain Verify   : code {hs['verify_code']} ({hs['verify_message']})"
        )
        for cert in report["certificates"]:
            role = "Leaf" if cert["index"] == 0 else f"Chain[{cert['index']}]"
            lines.append(
                f"   {role:<14} : Subject={cert['subject']} | Issuer={cert['issuer']}"
            )
            lines.append(
                f"                    PubKey={cert['public_key_algorithm']} ({cert['public_key_detail']}) "
                f"[{cert['key_classification']}]"
            )
            lines.append(
                f"                    CertSig={cert['signature_algorithm']} [{cert['sig_classification']}]"
            )
        lines.append("")
        dg = report["downgrade"]
        lines.append("3. CLASSICAL FALLBACK & DOWNGRADE SURFACE")
        if not dg["tested"]:
            lines.append("   Downgrade Check: SKIPPED (--single-handshake / --no-downgrade-check)")
        else:
            t12_lbl = f"ACCEPTED ({dg['tls12_cipher']})" if dg["accepts_tls12"] else "REJECTED"
            c13_lbl = (
                f"ACCEPTED ({dg['classical_tls13_group']})"
                if dg["accepts_classical_tls13"]
                else "REJECTED"
            )
            lines.append(f"   Legacy TLS 1.2 : {t12_lbl}")
            lines.append(f"   Classic TLS 1.3: {c13_lbl}")
            lines.append(f"   Surface Status : {dg['surface_status']}")
    else:
        lines.append("1. LOCAL PEM CERTIFICATE CHAIN")
        for cert in report["certificates"]:
            role = "Leaf" if cert["index"] == 0 else f"Chain[{cert['index']}]"
            lines.append(f"   {role:<14} : Subject={cert['subject']} | Issuer={cert['issuer']}")
            lines.append(
                f"                    PubKey={cert['public_key_algorithm']} ({cert['public_key_detail']}) "
                f"[{cert['key_classification']}]"
            )
            lines.append(
                f"                    CertSig={cert['signature_algorithm']} [{cert['sig_classification']}]"
            )
            lines.append(
                f"                    Validity={cert['not_before']} -> {cert['not_after']}"
            )

    ev = report["finma_05_2026_evidence"]
    lines.append("")
    lines.append(sub)
    lines.append("FINMA GUIDANCE 05/2026 EVIDENCE SUMMARY")
    lines.append(f"   Reference      : {ev['reference']}")
    lines.append(f"   HNDL KEX       : {ev['hndl_key_exchange_protection']}")
    lines.append(f"   Authentication : {ev['authentication_protection']}")
    lines.append(f"   Downgrade Risk : {ev['downgrade_surface']}")
    for note in ev["notes"]:
        lines.append(f"   - {note}")
    lines.append(bar)
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-check",
        description=(
            "Passive Post-Quantum TLS & X.509 certificate verification CLI "
            "wrapping OpenSSL 3.5+ / 4.1.0. Run only against authorized endpoints."
        ),
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Target endpoint as host[:port] (default port 443). Omit when using --cert.",
    )
    parser.add_argument(
        "--cert",
        metavar="PEM_FILE",
        help="Inspect a local PEM certificate or certificate chain offline (no network).",
    )
    parser.add_argument(
        "--sni",
        help="Override TLS Server Name Indication (SNI) hostname (defaults to target host).",
    )
    parser.add_argument(
        "--cafile",
        help="Custom CA PEM file for chain verification (useful for internal or local test PKI).",
    )
    parser.add_argument(
        "--openssl",
        help="Explicit path to an OpenSSL 3.5+ / 4.1+ binary.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Per-handshake timeout in seconds (default: 8.0).",
    )
    parser.add_argument(
        "--no-downgrade-check",
        "--single-handshake",
        dest="no_downgrade_check",
        action="store_true",
        help="Perform strictly one handshake and skip classical fallback probes.",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Output machine-readable JSON instead of the terminal scorecard.",
    )
    parser.add_argument(
        "--always-zero",
        action="store_true",
        help="Exit 0 even on PARTIAL (1) or FAIL (2) verdicts; runtime errors still exit 3.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.target and not args.cert:
        parser.error("Provide either a target (host[:port]) or --cert PEM_FILE.")
    if args.target and args.cert:
        parser.error("Specify either a network target or --cert PEM_FILE, not both.")

    try:
        openssl_info = find_openssl(args.openssl)
        if args.cert:
            report = inspect_local_cert_file(openssl_info, args.cert)
        else:
            host, port = parse_target(args.target)
            report = assess_endpoint(
                openssl_info=openssl_info,
                host=host,
                port=port,
                sni=args.sni,
                cafile=args.cafile,
                timeout=args.timeout,
                check_downgrade=(not args.no_downgrade_check),
            )
    except PqcCheckError as exc:
        if args.as_json:
            print(json.dumps({"tool": "pqc-check", "error": str(exc)}, indent=2))
        else:
            print(f"pqc-check error: {exc}", file=sys.stderr)
        return 3

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_terminal_report(report))

    return 0 if args.always_zero else int(report["verdict_code"])


if __name__ == "__main__":
    sys.exit(main())
