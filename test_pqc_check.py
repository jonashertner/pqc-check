#!/usr/bin/env python3
"""Live local end-to-end test suite for pqc_check.py.

Spins up 4 real local 127.0.0.1 OpenSSL 4.1.0 `s_server` instances on ephemeral
ports (ZERO external network connections or third-party scanning):
  1. Legacy TLS 1.2 + RSA-2048
     -> FAIL: Legacy TLSv1.2 + Classical KEX + Classical Cert
  2. Classical TLS 1.3 + X25519 + RSA-2048
     -> FAIL: Classical KEX + Classical Cert
  3. Half-Migrated Hybrid TLS 1.3 + X25519MLKEM768 + RSA-2048
     -> PARTIAL: Hybrid PQC KEX, Classical RSA Auth
  4. Full PQC TLS 1.3 + X25519MLKEM768 + ML-DSA-65
     -> PASS: Hybrid PQC KEX + FIPS 204/205 ML-DSA-65 Auth

Also tests:
  - Offline local PEM certificate inspection (--cert) for RSA-2048 & ML-DSA-65
  - Single-handshake mode (--no-downgrade-check)
  - Obsolete Kyber draft group classification
  - Guaranteed zero orphan server processes on teardown
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from typing import List

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import pqc_check  # noqa: E402


def alloc_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_port(port: int, proc: subprocess.Popen, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Local s_server exited prematurely (rc={proc.returncode}): {stderr}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Local s_server did not open 127.0.0.1:{port} within {timeout}s")


def pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class LocalOpenSSLServer:
    """Context manager guaranteeing clean start and zero-orphan teardown."""

    def __init__(self, openssl_path: str, extra_args: List[str]):
        self.openssl_path = openssl_path
        self.extra_args = extra_args
        self.port = alloc_ephemeral_port()
        self.proc: subprocess.Popen | None = None
        self.pid: int | None = None

    def __enter__(self) -> "LocalOpenSSLServer":
        cmd = [
            self.openssl_path,
            "s_server",
            "-accept",
            f"127.0.0.1:{self.port}",
            "-www",
        ] + self.extra_args
        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.pid = self.proc.pid
        wait_for_port(self.port, self.proc)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
            if self.proc.stdout:
                self.proc.stdout.close()
            if self.proc.stderr:
                self.proc.stderr.close()


class TestPqcCheckEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.openssl_info = pqc_check.find_openssl()
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="pqc_check_test_")
        td = cls.tmpdir.name
        cls.rsa_key = os.path.join(td, "rsa2048.key")
        cls.rsa_crt = os.path.join(td, "rsa2048.crt")
        cls.mldsa_key = os.path.join(td, "mldsa65.key")
        cls.mldsa_crt = os.path.join(td, "mldsa65.crt")
        cls.spawned_pids: List[int] = []

        subprocess.run(
            [
                cls.openssl_info.path,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                cls.rsa_key,
                "-out",
                cls.rsa_crt,
                "-days",
                "2",
                "-subj",
                "/CN=localhost",
            ],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [
                cls.openssl_info.path,
                "req",
                "-x509",
                "-newkey",
                "ML-DSA-65",
                "-nodes",
                "-keyout",
                cls.mldsa_key,
                "-out",
                cls.mldsa_crt,
                "-days",
                "2",
                "-subj",
                "/CN=localhost",
            ],
            check=True,
            capture_output=True,
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmpdir.cleanup()
        for pid in cls.spawned_pids:
            if pid_exists(pid):
                raise AssertionError(f"Orphan OpenSSL s_server process still alive: PID {pid}")

    def run_cli_json(self, args: List[str]) -> tuple[int, dict]:
        proc = subprocess.run(
            [sys.executable, os.path.join(SCRIPT_DIR, "pqc_check.py"), "--json"] + args,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertTrue(proc.stdout.strip(), f"Empty JSON stdout; stderr={proc.stderr}")
        return proc.returncode, json.loads(proc.stdout)

    def test_1_legacy_tls12_rsa2048(self) -> None:
        with LocalOpenSSLServer(
            self.openssl_info.path,
            ["-cert", self.rsa_crt, "-key", self.rsa_key, "-tls1_2"],
        ) as srv:
            assert srv.pid is not None
            self.spawned_pids.append(srv.pid)
            rc, data = self.run_cli_json(
                [f"127.0.0.1:{srv.port}", "--sni", "localhost", "--cafile", self.rsa_crt]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(data["verdict"], "FAIL")
            self.assertIn("Legacy TLSv1.2", data["verdict_summary"])
            self.assertEqual(data["handshake"]["protocol"], "TLSv1.2")
            self.assertTrue(data["handshake"]["chain_verified"])
            self.assertEqual(
                data["finma_05_2026_evidence"]["hndl_key_exchange_protection"],
                "UNPROTECTED_CLASSICAL",
            )
            self.assertEqual(
                data["finma_05_2026_evidence"]["authentication_protection"],
                "CLASSICAL_AUTH_ONLY",
            )
            self.assertEqual(
                data["finma_05_2026_evidence"]["downgrade_surface"],
                "TLS12_DOWNGRADE_OPEN",
            )
        self.assertFalse(pid_exists(srv.pid))

    def test_2_classical_tls13_x25519_rsa2048(self) -> None:
        with LocalOpenSSLServer(
            self.openssl_info.path,
            ["-cert", self.rsa_crt, "-key", self.rsa_key, "-tls1_3", "-groups", "X25519"],
        ) as srv:
            assert srv.pid is not None
            self.spawned_pids.append(srv.pid)
            rc, data = self.run_cli_json(
                [f"127.0.0.1:{srv.port}", "--sni", "localhost", "--cafile", self.rsa_crt]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(data["verdict"], "FAIL")
            self.assertEqual(data["verdict_summary"], "Classical KEX + Classical Cert")
            self.assertEqual(data["handshake"]["protocol"], "TLSv1.3")
            self.assertEqual(data["handshake"]["kex_group"], "X25519")
            self.assertEqual(data["handshake"]["kex_classification"], "CLASSICAL_PFS")
            self.assertFalse(data["downgrade"]["accepts_tls12"])
            self.assertTrue(data["downgrade"]["accepts_classical_tls13"])
            self.assertEqual(
                data["finma_05_2026_evidence"]["hndl_key_exchange_protection"],
                "UNPROTECTED_CLASSICAL",
            )
        self.assertFalse(pid_exists(srv.pid))

    def test_3_half_migrated_hybrid_tls13_rsa2048(self) -> None:
        with LocalOpenSSLServer(
            self.openssl_info.path,
            [
                "-cert",
                self.rsa_crt,
                "-key",
                self.rsa_key,
                "-tls1_3",
                "-groups",
                "X25519MLKEM768:X25519",
            ],
        ) as srv:
            assert srv.pid is not None
            self.spawned_pids.append(srv.pid)
            rc, data = self.run_cli_json(
                [f"127.0.0.1:{srv.port}", "--sni", "localhost", "--cafile", self.rsa_crt]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(data["verdict"], "PARTIAL")
            self.assertEqual(data["verdict_summary"], "Hybrid PQC KEX, Classical RSA Auth")
            self.assertEqual(data["handshake"]["protocol"], "TLSv1.3")
            self.assertEqual(data["handshake"]["kex_group"], "X25519MLKEM768")
            self.assertEqual(data["handshake"]["kex_classification"], "HYBRID_PQC")
            self.assertEqual(
                data["finma_05_2026_evidence"]["hndl_key_exchange_protection"],
                "PROTECTED_HYBRID_FIPS203",
            )
            self.assertEqual(
                data["finma_05_2026_evidence"]["authentication_protection"],
                "CLASSICAL_AUTH_ONLY",
            )
            self.assertFalse(data["downgrade"]["accepts_tls12"])
            self.assertTrue(data["downgrade"]["accepts_classical_tls13"])
            self.assertEqual(
                data["finma_05_2026_evidence"]["downgrade_surface"],
                "CLASSICAL_TLS13_FALLBACK_ONLY",
            )
        self.assertFalse(pid_exists(srv.pid))

    def test_4_full_pqc_tls13_x25519mlkem768_mldsa65(self) -> None:
        with LocalOpenSSLServer(
            self.openssl_info.path,
            [
                "-cert",
                self.mldsa_crt,
                "-key",
                self.mldsa_key,
                "-tls1_3",
                "-groups",
                "X25519MLKEM768",
            ],
        ) as srv:
            assert srv.pid is not None
            self.spawned_pids.append(srv.pid)
            rc, data = self.run_cli_json(
                [f"127.0.0.1:{srv.port}", "--sni", "localhost", "--cafile", self.mldsa_crt]
            )
            self.assertEqual(rc, 0)
            self.assertEqual(data["verdict"], "PASS")
            self.assertIn("Hybrid PQC KEX", data["verdict_summary"])
            self.assertIn("ML-DSA-65", data["verdict_summary"])
            self.assertEqual(data["handshake"]["protocol"], "TLSv1.3")
            self.assertEqual(data["handshake"]["kex_group"], "X25519MLKEM768")
            self.assertEqual(data["handshake"]["peer_sig_type"], "mldsa65")
            self.assertTrue(data["handshake"]["chain_verified"])
            self.assertEqual(
                data["finma_05_2026_evidence"]["hndl_key_exchange_protection"],
                "PROTECTED_HYBRID_FIPS203",
            )
            self.assertEqual(
                data["finma_05_2026_evidence"]["authentication_protection"],
                "PQC_VERIFIED_CHAIN",
            )
            self.assertFalse(data["downgrade"]["accepts_tls12"])
            self.assertFalse(data["downgrade"]["accepts_classical_tls13"])
            self.assertEqual(
                data["finma_05_2026_evidence"]["downgrade_surface"],
                "STRICT_PQC_ONLY",
            )

            # Also verify human-readable terminal scorecard and single-handshake mode
            text_proc = subprocess.run(
                [
                    sys.executable,
                    os.path.join(SCRIPT_DIR, "pqc_check.py"),
                    f"127.0.0.1:{srv.port}",
                    "--sni",
                    "localhost",
                    "--cafile",
                    self.mldsa_crt,
                    "--single-handshake",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(text_proc.returncode, 0)
            self.assertIn("[PASS]", text_proc.stdout)
            self.assertIn("FINMA GUIDANCE 05/2026 EVIDENCE SUMMARY", text_proc.stdout)
            self.assertIn("SKIPPED", text_proc.stdout)
        self.assertFalse(pid_exists(srv.pid))

    def test_5_offline_pem_cert_inspection(self) -> None:
        rc_rsa, data_rsa = self.run_cli_json(["--cert", self.rsa_crt])
        self.assertEqual(rc_rsa, 2)
        self.assertEqual(data_rsa["verdict"], "FAIL")
        self.assertEqual(data_rsa["certificates"][0]["key_classification"], "CLASSICAL")

        rc_pq, data_pq = self.run_cli_json(["--cert", self.mldsa_crt])
        self.assertEqual(rc_pq, 0)
        self.assertEqual(data_pq["verdict"], "PASS")
        self.assertEqual(data_pq["certificates"][0]["public_key_algorithm"], "ML-DSA-65")
        self.assertEqual(data_pq["certificates"][0]["key_classification"], "PQC_STANDARD")

    def test_6_obsolete_kyber_draft_classification(self) -> None:
        cls_name, ref = pqc_check.classify_kex_group("X25519Kyber768Draft00", "TLS_AES_256_GCM_SHA384", "TLSv1.3")
        self.assertEqual(cls_name, "OBSOLETE_DRAFT_PQC")
        self.assertIn("obsolete", ref.lower())

        cls_std, _ = pqc_check.classify_kex_group("SecP256r1MLKEM768", "TLS_AES_256_GCM_SHA384", "TLSv1.3")
        self.assertEqual(cls_std, "HYBRID_PQC")

    def test_7_hybrid_tls13_with_open_tls12_downgrade(self) -> None:
        with LocalOpenSSLServer(
            self.openssl_info.path,
            [
                "-cert",
                self.rsa_crt,
                "-key",
                self.rsa_key,
                "-groups",
                "X25519MLKEM768:X25519",
            ],
        ) as srv:
            assert srv.pid is not None
            self.spawned_pids.append(srv.pid)
            rc, data = self.run_cli_json(
                [f"127.0.0.1:{srv.port}", "--sni", "localhost", "--cafile", self.rsa_crt]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(data["verdict"], "PARTIAL")
            self.assertEqual(data["handshake"]["kex_group"], "X25519MLKEM768")
            self.assertTrue(data["downgrade"]["accepts_tls12"])
            self.assertEqual(
                data["finma_05_2026_evidence"]["downgrade_surface"],
                "TLS12_DOWNGRADE_OPEN",
            )
        self.assertFalse(pid_exists(srv.pid))

    def test_8_missing_openssl_binary_error_exit_3(self) -> None:
        rc, data = self.run_cli_json(["--openssl", "/nonexistent/openssl", "--cert", self.rsa_crt])
        self.assertEqual(rc, 3)
        self.assertIn("error", data)

    def test_9_dual_cert_full_pqc_downgraded_to_partial_when_tls12_open(self) -> None:
        with LocalOpenSSLServer(
            self.openssl_info.path,
            [
                "-cert",
                self.mldsa_crt,
                "-key",
                self.mldsa_key,
                "-dcert",
                self.rsa_crt,
                "-dkey",
                self.rsa_key,
                "-groups",
                "X25519MLKEM768:X25519",
            ],
        ) as srv:
            assert srv.pid is not None
            self.spawned_pids.append(srv.pid)
            rc, data = self.run_cli_json(
                [f"127.0.0.1:{srv.port}", "--sni", "localhost", "--cafile", self.mldsa_crt]
            )
            self.assertEqual(rc, 1)
            self.assertEqual(data["verdict"], "PARTIAL")
            self.assertIn("TLS 1.2 Downgrade Open", data["verdict_summary"])
            self.assertEqual(data["handshake"]["kex_group"], "X25519MLKEM768")
            self.assertEqual(data["handshake"]["peer_sig_type"], "mldsa65")
            self.assertEqual(
                data["finma_05_2026_evidence"]["authentication_protection"],
                "PQC_VERIFIED_CHAIN",
            )
            self.assertTrue(data["downgrade"]["accepts_tls12"])
            self.assertEqual(
                data["finma_05_2026_evidence"]["downgrade_surface"],
                "TLS12_DOWNGRADE_OPEN",
            )
        self.assertFalse(pid_exists(srv.pid))


if __name__ == "__main__":
    unittest.main(verbosity=2)
