#!/usr/bin/env python3
"""
test_etgar_v360.py — Unified V36.0.3 Acceptance, Concurrency, Atomicity & Cumulative Deadline Suite
Covers ALL 18 baseline V36.0.2 tests + ALL 24 peer-reviewed V36.0.3 integration & adversarial tests:
  - Suite A (A01–A06): Security, SSRF, DNS overflow rejection, redirects, live TLS hostname, XSS/path traversal
  - Suite B (B01–B03): RFC 8785 JCS conformance, NFC!=NFD, strict UTF-8 & BOM rejection, duplicate provenance
  - Suite D (D01–D04): Selection smoke test, Clean Article Challenge, tri-state retraction, explicit population breakdowns
  - Suite G (G01–G07): HTTP errors, kernel lock, atomic write, CollectionBudget, single-source config, rate-limit deadline, post-fetch hard cutoff & run_scout orphan cleanup
  - Suite H (H01–H11): DeadlineSocket & Cumulative Network I/O Deadline via real `etgar_scout.safe_fetch_bytes()` & `PinnedHTTPSConnection` (SSLWantRead/Write, partial writes, makefile refcount, ssl.pending(), Slow-Drip Content-Length & chunked, Slow-Drip headers, multi-hop redirects, handshake failure 0-FD-leak, full HTTPResponse lifecycle, non-mutation of SSLContext, post-I/O & post-EOF deadline checks)
  - Suite L (L01–L07): CrashSafeLock TCP-barrier synchronized subprocesses (stale lock & clean lock), real SIGKILL recovery, corrupt metadata resilience, POSIX os.fork() isolation & single register_at_fork hook, Windows lock error discrimination, write-all partial metadata loop
  - Suite W (W01–W06): atomic_write_bytes 4-subprocess race, fail-closed EOPNOTSUPP & no fallback on PermissionError, publish-vs-cleanup separation, cleanup_orphan_temps lock guard, Windows fallback inside atomic_write_bytes (winerror 1 & 50) + real Windows NTFS test
  - Suite P (P01): HTML zero-external-link (Google Fonts removed) offline polish verification
"""

import copy
import datetime
import errno
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import etgar_scout as es

HERE = Path(__file__).resolve().parent
CONFIG_PATH = HERE / "etgar_config.json"


def _open_fd_count() -> int:
    if os.path.isdir("/proc/self/fd"):
        return len(os.listdir("/proc/self/fd"))
    return -1


def _make_win_oserror(winerror: int, err_no: int = 0, msg: str = "winerr") -> OSError:
    exc = OSError(err_no, msg)
    exc.winerror = winerror
    return exc


def _run_synchronized_subprocesses(worker_script: str, n_procs: int, extra_args_list):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    barrier_port = srv.getsockname()[1]
    srv.listen(n_procs + 2)
    srv.settimeout(10.0)

    ready_conns = []
    barrier_err = []

    def _barrier_coordinator():
        try:
            while len(ready_conns) < n_procs:
                conn, _ = srv.accept()
                ready_conns.append(conn)
            for c in ready_conns:
                c.sendall(b"G")
        except Exception as exc:
            barrier_err.append(exc)
        finally:
            for c in ready_conns:
                try:
                    c.close()
                except OSError:
                    pass
            srv.close()

    coord = threading.Thread(target=_barrier_coordinator, daemon=True)
    coord.start()

    cwd = str(HERE)
    procs = []
    for i in range(n_procs):
        cmd = [sys.executable, "-c", worker_script, str(barrier_port), str(i)] + list(extra_args_list[i])
        procs.append(subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))

    outputs = []
    for p in procs:
        out, err = p.communicate(timeout=15)
        outputs.append((p.returncode, out.strip(), err.strip()))
    coord.join(timeout=5)
    if barrier_err:
        raise RuntimeError(f"Barrier coordinator failed: {barrier_err[0]}")
    return outputs


LOCK_RACE_WORKER = (
    "import json, socket, sys, time\n"
    "from pathlib import Path\n"
    "import etgar_scout as es\n"
    "port = int(sys.argv[1]); idx = int(sys.argv[2])\n"
    "lock_path = Path(sys.argv[3]); hold_sec = float(sys.argv[4])\n"
    "s = socket.create_connection(('127.0.0.1', port), timeout=10)\n"
    "assert s.recv(1) == b'G'\n"
    "s.close()\n"
    "lk = es.CrashSafeLock(lock_path, f'SUBPROC-{idx}')\n"
    "try:\n"
    "    rec = lk.acquire()\n"
    "    time.sleep(hold_sec)\n"
    "    ino = lock_path.stat().st_ino\n"
    "    lk.release()\n"
    "    print(json.dumps({'status': 'ACQUIRED', 'idx': idx, 'recovered': rec is not None, 'ino': ino}))\n"
    "except es.LockConflictError as exc:\n"
    "    print(json.dumps({'status': 'BLOCKED', 'idx': idx, 'msg': str(exc)}))\n"
)

ATOMIC_RACE_WORKER = (
    "import json, socket, sys\n"
    "from pathlib import Path\n"
    "import etgar_scout as es\n"
    "port = int(sys.argv[1]); idx = int(sys.argv[2])\n"
    "target_path = Path(sys.argv[3])\n"
    "payload = f'WINNER_PAYLOAD_FROM_PROC_{idx}_' + ('X' * 4096)\n"
    "s = socket.create_connection(('127.0.0.1', port), timeout=10)\n"
    "assert s.recv(1) == b'G'\n"
    "s.close()\n"
    "try:\n"
    "    es.atomic_write_bytes(target_path, payload.encode('utf-8'), overwrite=False)\n"
    "    print(json.dumps({'status': 'WROTE', 'idx': idx, 'len': len(payload)}))\n"
    "except FileExistsError:\n"
    "    print(json.dumps({'status': 'EXISTS', 'idx': idx}))\n"
)


class _ScriptedWantSocket:
    def __init__(
        self,
        real_sock: socket.socket,
        read_faults=None,
        write_faults=None,
        max_write_chunk: int = 4,
        on_read=None,
        on_write=None,
        on_handshake=None,
    ):
        self._real = real_sock
        self._real.setblocking(False)
        self._read_faults = list(read_faults or [])
        self._write_faults = list(write_faults or [])
        self._max_write_chunk = max_write_chunk
        self._on_read = on_read
        self._on_write = on_write
        self._on_handshake = on_handshake
        self.closed = False

    def setblocking(self, flag: bool):
        self._real.setblocking(flag)

    def fileno(self) -> int:
        return self._real.fileno()

    def do_handshake(self):
        if self._on_handshake:
            self._on_handshake()

    def recv_into(self, buf, nbytes=None, flags=0):
        if self._read_faults:
            exc = self._read_faults.pop(0)
            if exc is not None:
                raise exc
        n = self._real.recv_into(buf, nbytes if nbytes is not None else len(buf), flags)
        if self._on_read:
            self._on_read(n)
        return n

    def send(self, data, flags=0):
        if self._write_faults:
            exc = self._write_faults.pop(0)
            if exc is not None:
                raise exc
        mv = memoryview(data)
        sent = self._real.send(mv[: self._max_write_chunk], flags)
        if self._on_write:
            self._on_write(sent)
        return sent

    def close(self):
        self.closed = True
        self._real.close()


# ==============================================================================
# SUITE A: SECURITY & BOUNDARIES (BASELINE V36.0.2 PRESERVED)
# ==============================================================================

class TestSuiteA_SecurityAndBoundaries(unittest.TestCase):
    def setUp(self):
        self.allowlist = ["api.openalex.org", "www.hayadan.org.il"]
        self.policy = {
            "https_only": True,
            "allowed_ports": [443],
            "block_url_credentials": True,
            "max_redirects": 3,
            "max_response_bytes": 1024 * 64,
            "request_timeout_sec": 5,
            "max_dns_records": 16,
        }

    def test_A01_special_and_private_ipv4_ipv6_and_mapped_blocked(self):
        blocked_ips = [
            "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1",
            "169.254.169.254", "100.64.0.1", "192.0.2.1", "224.0.0.1", "0.0.0.0",
            "::1", "::", "fe80::1", "fc00::1", "ff02::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
        ]
        for addr in blocked_ips:
            self.assertFalse(es.is_public_ip(addr), f"Non-public IP should be blocked: {addr}")
        self.assertTrue(es.is_public_ip("93.184.216.34"))
        self.assertTrue(es.is_public_ip("2606:2800:220:1:248:1893:25c8:1946"))

        with self.assertRaises(es.SecurityBlockError):
            es.validate_url_policy("https://localhost/secret", self.allowlist, self.policy)

    def test_A02_file_scheme_http_credentials_and_non443_port_blocked(self):
        pub_dns = lambda h, p: ["93.184.216.34"]
        for bad_url in [
            "file:///etc/passwd",
            "http://api.openalex.org/works",
            "https://user:pass@api.openalex.org/works",
            "https://api.openalex.org:8443/works",
            "https://evil.example/works",
            "https://127.0.0.1/works",
        ]:
            with self.assertRaises(es.SecurityBlockError, msg=f"Should block {bad_url}"):
                es.validate_url_policy(bad_url, self.allowlist, self.policy, dns_resolver=pub_dns)

    def test_A03_dns_multi_record_and_overflow_17th_ip_rejected(self):
        mixed_dns = lambda h, p: ["93.184.216.34", "::ffff:192.168.0.10"]
        with self.assertRaises(es.SecurityBlockError):
            es.validate_url_policy("https://api.openalex.org/works", self.allowlist, self.policy, dns_resolver=mixed_dns)

        public_16 = [f"93.184.216.{i}" for i in range(1, 17)]
        with self.assertRaises(es.SecurityBlockError):
            es.validate_url_policy("https://api.openalex.org/works", self.allowlist, self.policy, dns_resolver=lambda h, p: public_16 + ["127.0.0.1"])
        with self.assertRaises(es.SecurityBlockError):
            es.validate_url_policy("https://api.openalex.org/works", self.allowlist, self.policy, dns_resolver=lambda h, p: public_16 + ["93.184.216.17"])

        _p, _h, _port, ips = es.validate_url_policy("https://api.openalex.org/works", self.allowlist, self.policy, dns_resolver=lambda h, p: public_16)
        self.assertEqual(len(ips), 16)

    def test_A04_redirect_revalidation_host_header_and_dns_rebinding_between_requests(self):
        seen_calls = []

        def fake_dns_rebinding(host, port):
            if len(seen_calls) == 0:
                return ["93.184.216.34"]
            return ["127.0.0.1"]

        def transport_ok(url, pinned_ip, port, headers):
            seen_calls.append((url, pinned_ip, headers["Host"]))
            return 200, {}, b'{"ok":true}'

        _final_u, status, _body = es.safe_fetch_bytes(
            "https://api.openalex.org/works",
            self.allowlist,
            self.policy,
            dns_resolver=fake_dns_rebinding,
            transport_override=transport_ok,
        )
        self.assertEqual(status, 200)
        self.assertEqual(seen_calls[0][1], "93.184.216.34")
        self.assertEqual(seen_calls[0][2], "api.openalex.org")

        with self.assertRaises(es.SecurityBlockError):
            es.safe_fetch_bytes(
                "https://api.openalex.org/works",
                self.allowlist,
                self.policy,
                dns_resolver=fake_dns_rebinding,
                transport_override=transport_ok,
            )

        pub_dns = lambda h, p: ["93.184.216.34"] if h == "api.openalex.org" else ["10.0.0.1"]
        with self.assertRaises(es.SecurityBlockError):
            es.safe_fetch_bytes(
                "https://api.openalex.org/works",
                self.allowlist,
                self.policy,
                dns_resolver=pub_dns,
                transport_override=lambda u, i, p, h: (302, {"location": "https://127.0.0.1/admin"}, b""),
            )
        with self.assertRaises(es.SecurityBlockError):
            es.safe_fetch_bytes(
                "https://api.openalex.org/works",
                self.allowlist,
                self.policy,
                dns_resolver=pub_dns,
                transport_override=lambda u, i, p, h: (301, {"location": "https://attacker.example/payload"}, b""),
            )

        conn = es.PinnedHTTPSConnection("api.openalex.org", "93.184.216.34", 443, 5, ssl.create_default_context())
        with self.assertRaises(es.SecurityBlockError):
            conn.set_tunnel("evil.example")

    def test_A05_live_tls_hostname_verification_on_pinned_ip(self):
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            self.skipTest("openssl binary not installed in this environment")

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)

            def _make_cert(prefix: str, san: str):
                key_p = tdp / f"{prefix}.key"
                crt_p = tdp / f"{prefix}.crt"
                cmd = [
                    openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key_p), "-out", str(crt_p),
                    "-days", "1", "-subj", f"/CN={prefix}.test",
                    "-addext", f"subjectAltName={san}",
                ]
                proc = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return key_p, crt_p

            good_key, good_crt = _make_cert("good", "DNS:api.openalex.org")
            wrong_key, wrong_crt = _make_cert("wrong", "DNS:wrong.example.org,IP:127.0.0.1")

            def _serve_once(key_path: Path, crt_path: Path):
                srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                srv_ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", 0))
                port = srv.getsockname()[1]
                srv.listen(1)

                def _worker():
                    try:
                        raw_c, _ = srv.accept()
                        try:
                            with srv_ctx.wrap_socket(raw_c, server_side=True) as tls_c:
                                tls_c.recv(1024)
                                tls_c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                        except Exception:
                            pass
                        finally:
                            raw_c.close()
                    finally:
                        srv.close()

                th = threading.Thread(target=_worker, daemon=True)
                th.start()
                return port, th

            port1, th1 = _serve_once(good_key, good_crt)
            cli_ctx1 = ssl.create_default_context(cafile=str(good_crt))
            conn1 = es.PinnedHTTPSConnection("api.openalex.org", "127.0.0.1", port1, timeout=5, context=cli_ctx1)
            resp1 = None
            try:
                conn1.request("GET", "/works", headers={"Host": "api.openalex.org", "Connection": "close"})
                resp1 = conn1.getresponse()
                self.assertEqual(resp1.status, 200)
                self.assertEqual(resp1.read(), b"OK")
            finally:
                if resp1 is not None:
                    resp1.close()
                conn1.close()
                th1.join(timeout=2)

            port2, th2 = _serve_once(wrong_key, wrong_crt)
            cli_ctx2 = ssl.create_default_context(cafile=str(wrong_crt))
            conn2 = es.PinnedHTTPSConnection("api.openalex.org", "127.0.0.1", port2, timeout=5, context=cli_ctx2)
            try:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    conn2.request("GET", "/works", headers={"Host": "api.openalex.org", "Connection": "close"})
            finally:
                conn2.close()
                th2.join(timeout=2)

    def test_A06_prompt_injection_xss_and_path_traversal_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            cfg["output_dir"] = td
            cfg_path = Path(td) / "cfg.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            _jp, _sp, hp, doc = es.run_scout(cfg_path, demo_mode=True)
            html_out = hp.read_text(encoding="utf-8")
            self.assertIn("Content-Security-Policy", html_out)
            self.assertNotIn("<script>alert(1)</script>", html_out)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_out)
            inj_items = [it for it in doc["payload"]["items"] if it["signals"]["untrusted_injection_pattern_detected"]]
            self.assertGreaterEqual(len(inj_items), 1)

            for bad_name in ["../escape.json", "/etc/evil.json", "..\\win.json", "sub/nested.json"]:
                with self.assertRaises(es.SecurityBlockError):
                    es.resolve_safe_output_path(Path(td), bad_name)


# ==============================================================================
# SUITE B: RFC 8785 JCS & DIAGNOSTIC INTEGRITY (BASELINE V36.0.2 PRESERVED)
# ==============================================================================

class TestSuiteB_RFC8785JCSAndDiagnosticIntegrity(unittest.TestCase):
    def test_B01_official_rfc8785_jcs_numbers_utf16_keys_and_unicode_nfc_nfd(self):
        num_vectors = [
            (0.0, "0"), (-0.0, "0"), (1.0, "1"), (1e-5, "0.00001"), (1e-6, "0.000001"),
            (1e-7, "1e-7"), (1e20, "100000000000000000000"), (1e21, "1e+21"),
            (333333333.33333329, "333333333.3333333"), (4.50, "4.5"), (5e-324, "5e-324"),
        ]
        for val, exp in num_vectors:
            self.assertEqual(es.jcs_format_number(val), exp)

        rfc_obj = {
            "\u20ac": "Euro Sign", "\r": "Carriage Return", "1": "One", "\u0080": "Control",
            "\ufb33": "Hebrew Letter Dalet With Dagesh", "\U0001f600": "Emoji: Grinning Face",
            "\u00f6": "Latin Small Letter O With Diaeresis",
        }
        got_jcs = es.jcs_serialize_str(rfc_obj)
        expected_jcs = (
            '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis",'
            '"\u20ac":"Euro Sign","\U0001f600":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}'
        )
        self.assertEqual(got_jcs, expected_jcs)

        nfc_bytes = es.canonical_json_bytes({"k": "caf\u00e9"})
        nfd_bytes = es.canonical_json_bytes({"k": "cafe\u0301"})
        self.assertNotEqual(nfc_bytes, nfd_bytes)
        self.assertNotEqual(es.sha256_bytes(nfc_bytes), es.sha256_bytes(nfd_bytes))

    def test_B02_distinct_diagnostic_error_modes_including_invalid_utf8(self):
        payload = {"run_id": "R1", "items": [{"title": "Bianfu Cave"}]}
        signed = es.build_signed_briefing(payload)
        valid_bytes = (json.dumps(signed, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        valid_sidecar = f"{es.sha256_bytes(valid_bytes)}  brief.json\n"

        self.assertEqual(es.verify_briefing_bytes(valid_bytes, valid_sidecar)["code"], "OK")
        self.assertEqual(es.verify_briefing_bytes(valid_bytes, ("0" * 64) + "  brief.json\n")["code"], "SIDECAR_FILE_SHA256_MISMATCH")
        self.assertEqual(es.verify_briefing_bytes(valid_bytes.replace(b"Bianfu Cave", b"Bianpu Cave"))["code"], "PAYLOAD_SHA256_MISMATCH")
        self.assertEqual(es.verify_briefing_bytes(es.UTF8_BOM + valid_bytes)["code"], "UTF8_BOM_DETECTED")
        self.assertEqual(es.verify_briefing_bytes(b"\xff\xfe\x80invalid")["code"], "INVALID_UTF8_ENCODING")

        bad_schema = copy.deepcopy(signed)
        bad_schema["schema"] = "unknown_v9"
        self.assertEqual(es.verify_briefing_bytes(json.dumps(bad_schema).encode("utf-8"))["code"], "SCHEMA_VALIDATION_ERROR")
        self.assertEqual(es.verify_briefing_bytes(b"{broken json")["code"], "JSON_SYNTAX_ERROR")

    def test_B03_duplicate_content_across_two_urls_preserves_both_sources(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            cfg["output_dir"] = td
            cfg_path = Path(td) / "cfg.json"
            cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
            jp, sp, _hp, doc = es.run_scout(cfg_path, demo_mode=True)

            ver = es.verify_briefing_bytes(jp.read_bytes(), sp.read_text(encoding="utf-8"))
            self.assertTrue(ver["ok"])
            self.assertTrue(ver["sidecar_verified"])

            w1001 = [it for it in doc["payload"]["items"] if "Revised luminescence chronology" in it["title"]]
            self.assertEqual(len(w1001), 1)
            self.assertIn(
                "https://www.sciencedaily.com/releases/2026/11/mirror-w1001.htm",
                w1001[0]["provenance"]["duplicate_source_urls"],
            )


# ==============================================================================
# SUITE D: SELECTION SMOKE, CLEAN CHALLENGE, TRI-STATE & POPULATION BREAKDOWN
# ==============================================================================

class TestSuiteD_SelectionSmokeCleanChallengeAndTriStateRetraction(unittest.TestCase):
    def _build_balanced_corpus(self):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        def mk(sid, title, body, url, stype="peer_reviewed_or_preprint_metadata", topic="t"):
            raw = f"{title}\n\n{body}"
            return {
                "original_url": url, "final_url": url, "fetched_at": now,
                "source_id": sid, "source_title": title, "publisher": sid,
                "source_type": stype, "publication_date": now[:10], "doi": "", "pmid": "",
                "is_retracted": False, "retraction_status": "NOT_RETRACTED",
                "retraction_check_method": "test_fixture",
                "raw_text": raw, "raw_content_sha256": es.sha256_text_utf8(raw),
                "extractor_version": es.EXTRACTOR_VERSION, "topic": topic, "query_used": "q",
            }

        random_pool = []
        for i in range(10):
            title = f"Breakthrough miracle theory collapses in study {i}" if i % 2 == 0 else f"Calibration report on mineral isotope sample {i}"
            src = "big_source" if i < 6 else f"small_source_{i}"
            random_pool.append(mk(src, title, f"Measured n={40+i} specimens with standard calibration controls.", f"https://api.openalex.org/works/R{i}"))

        interest_pool = [
            mk("big_source", "Clean neutral stratigraphy study A", "Detailed quartz OSL sample measurements across 8 strata.", "https://api.openalex.org/works/I1", topic="paleo"),
            mk("big_source", "Breakthrough shocking paleo discovery B", "Preliminary fragment analysis with sensational headline.", "https://api.openalex.org/works/I2", topic="paleo"),
            mk("small_source", "Neutral paleoclimate pollen series C", "Pollen core percentages across 12 horizons.", "https://api.openalex.org/works/I3", topic="paleo"),
        ]
        counter_pool = [
            mk("openalex", "Systematic review and replication of claim X showing null effect", "Pooled d=0.02 across 12 preregistered replications.", "https://api.openalex.org/works/C1"),
        ]
        discovery_pool = [
            mk("small_disc", "Hydrothermal vent manganese oxidation rates", "Measured in situ across 5 deep-sea vents.", "https://api.openalex.org/works/D1"),
        ]
        return {"interest": interest_pool, "counter": counter_pool, "random": random_pool, "discovery": discovery_pool}

    def test_D01_selection_bias_smoke_test_within_declared_frame(self):
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        cands = self._build_balanced_corpus()
        p = es.run_selection_pipeline(cands, [], cfg, "cfgsha", "RUN-D1", "2026-11-29|seed1")

        int_items = [it for it in p["items"] if it["track"] == "interest"]
        self.assertEqual(len(int_items), 2)
        self.assertEqual({it["provenance"]["source_id"] for it in int_items}, {"big_source", "small_source"})

        cnt_items = [it for it in p["items"] if it["track"] == "counter"]
        self.assertEqual(len(cnt_items), 1)
        self.assertEqual(cnt_items[0]["counter_mode"], "QUERY_BASED_COUNTER")
        self.assertEqual(cnt_items[0]["semantic_status"], "NOT_ASSESSED")

        sens_total = neut_total = 0
        for s in range(30):
            ps = es.run_selection_pipeline({"interest": [], "counter": [], "random": cands["random"], "discovery": []}, [], cfg, "cfgsha", f"R{s}", f"seed-{s}")
            for it in ps["items"]:
                if it["signals"]["sensational_headline_Lexicon"]:
                    sens_total += 1
                else:
                    neut_total += 1
        ratio = sens_total / (sens_total + neut_total)
        self.assertTrue(0.25 <= ratio <= 0.75, f"Smoke test detected coarse sensational bias: ratio={ratio}")

        cfg2 = copy.deepcopy(cfg)
        cfg2["tracks"]["interest"]["queries"] = []
        p_a = es.run_selection_pipeline(cands, [], cfg, "cfgsha", "RA", "fixed-seed")
        p_b = es.run_selection_pipeline(cands, [], cfg2, "cfgsha", "RB", "fixed-seed")
        self.assertEqual(
            [it["item_id"] for it in p_a["items"] if it["track"] in ("random", "discovery")],
            [it["item_id"] for it in p_b["items"] if it["track"] in ("random", "discovery")],
        )
        self.assertFalse(p_a["auto_learn_from_clicks"])

    def test_D02_clean_article_challenge_and_retracted_source_visibility(self):
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        cands, cov = es.build_demo_corpus(datetime.datetime.now(datetime.timezone.utc).isoformat())
        p = es.run_selection_pipeline(cands, cov, cfg, "cfgsha", "RUN-CLEAN", "2026-11-29|clean")

        self.assertGreaterEqual(p["selection_audit"]["clean_neutral_items_presented"], 5)
        for it in p["items"]:
            self.assertEqual(it["signals"]["background_statistical_verdict"], "NONE (V36.0 Scout does not adjudicate)")
            self.assertEqual(it["verification_axes"]["PRIMARY_SOURCE_VERIFICATION"]["status"], "NOT_VERIFIED")
            self.assertIn(it["retraction_status"], ("NOT_RETRACTED", "UNKNOWN"))

        ret_list = p["retracted_sources"]
        self.assertEqual(len(ret_list), 1)
        self.assertEqual(ret_list[0]["source_status"], "RETRACTED_SOURCE")
        self.assertEqual(ret_list[0]["retraction_status"], "RETRACTED")
        self.assertTrue(ret_list[0]["retraction_notice"])
        self.assertEqual(p["selection_audit"]["retracted_sources_flagged"], 1)

        html_str = es.render_morning_briefing_html(es.build_signed_briefing(p))
        self.assertIn("RETRACTED_SOURCE", html_str)
        self.assertIn("RETRACTION_STATUS: UNKNOWN", html_str)

    def test_D03_europepmc_openalex_rss_tri_state_retraction_status(self):
        epmc_meta = {"id": "europepmc", "name": "Europe PMC", "source_type": "biomedical_life_sciences_abstract"}
        now = "2026-11-29T00:00:00Z"

        epmc_payload = json.dumps({
            "resultList": {
                "result": [
                    {"title": "Study with explicit flag", "abstractText": "Sample text A.", "pmid": "111", "is_retracted": True},
                    {"title": "Study with pubTypeList retraction", "abstractText": "Sample text B.", "pmid": "222", "pubTypeList": {"pubType": ["Journal Article", "Retracted Publication"]}},
                    {"title": "Study without retraction check", "abstractText": "Sample text C.", "pmid": "333"},
                ]
            }
        }).encode("utf-8")

        parsed_no_checker = es.parse_europepmc_response(epmc_payload, epmc_meta, "https://www.ebi.ac.uk/x", now, retraction_checker=None)
        self.assertEqual(parsed_no_checker[0]["retraction_status"], "RETRACTED")
        self.assertTrue(parsed_no_checker[0]["is_retracted"])
        self.assertEqual(parsed_no_checker[1]["retraction_status"], "RETRACTED")
        self.assertTrue(parsed_no_checker[1]["is_retracted"])
        self.assertEqual(parsed_no_checker[2]["retraction_status"], "UNKNOWN")
        self.assertFalse(parsed_no_checker[2]["is_retracted"])

        parsed_checked = es.parse_europepmc_response(
            epmc_payload, epmc_meta, "https://www.ebi.ac.uk/x", now,
            retraction_checker=lambda pmid, doi: ("NOT_RETRACTED", "mock_epmc_status_api") if pmid == "333" else ("UNKNOWN", "err"),
        )
        self.assertEqual(parsed_checked[2]["retraction_status"], "NOT_RETRACTED")

        allowlist = ["www.ebi.ac.uk"]
        policy = {"https_only": True, "allowed_ports": [443], "max_redirects": 2, "max_response_bytes": 65536, "request_timeout_sec": 5, "max_dns_records": 16}

        st_ret, _ = es.check_europepmc_retraction_status(
            "12345", "", allowlist, policy,
            fetch_fn=lambda u, a, p, timeout_override=None: (u, 200, json.dumps({"resultList": {"result": [{"pmid": "12345", "pubTypeList": {"pubType": ["Retracted Publication"]}}]}}).encode("utf-8")),
        )
        self.assertEqual(st_ret, "RETRACTED")

        st_ok, _ = es.check_europepmc_retraction_status(
            "12345", "", allowlist, policy,
            fetch_fn=lambda u, a, p, timeout_override=None: (u, 200, json.dumps({"resultList": {"result": [{"pmid": "12345", "pubTypeList": {"pubType": ["Journal Article"]}}]}}).encode("utf-8")),
        )
        self.assertEqual(st_ok, "NOT_RETRACTED")

        def _failing_fetch(*args, **kwargs):
            raise RuntimeError("network down")
        st_fail, _ = es.check_europepmc_retraction_status("12345", "", allowlist, policy, fetch_fn=_failing_fetch)
        self.assertEqual(st_fail, "UNKNOWN")

        oa_raw = json.dumps({"results": [{"display_name": "OpenAlex missing flag work"}]}).encode("utf-8")
        oa_items = es.parse_openalex_response(oa_raw, {"id": "openalex", "name": "OpenAlex"}, "https://api.openalex.org/w", now)
        self.assertEqual(oa_items[0]["retraction_status"], "UNKNOWN")

        rss_raw = b"<rss><channel><item><title>RSS Article Title Here</title><description>RSS body description text here.</description><link>https://www.hayadan.org.il/a</link></item></channel></rss>"
        rss_items = es.parse_rss_response(rss_raw, {"id": "hayadan_rss", "name": "Hayadan"}, "https://www.hayadan.org.il/feed", now)
        self.assertEqual(rss_items[0]["retraction_status"], "UNKNOWN")

    def test_D04_retraction_status_population_clarification_and_timeout_scope_disclaimer(self):
        """Athena Polish #2: clarifies presented (9) vs candidates (10) retraction populations + timeout_scope disclaimer."""
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        cands, cov = es.build_demo_corpus("2026-11-29T00:00:00Z")
        p = es.run_selection_pipeline(cands, cov, cfg, "cfgsha", "RUN-POP", "2026-11-29|pop")
        sa = p["selection_audit"]

        self.assertEqual(sum(sa["presented_retraction_status_breakdown"].values()), sa["total_selected"] + sa["retracted_sources_flagged"])
        self.assertEqual(sum(sa["candidates_retraction_status_breakdown"].values()), sa["total_candidates_seen"])
        self.assertEqual(sa["retraction_status_breakdown"], sa["presented_retraction_status_breakdown"])
        self.assertIn("presented_items_plus_retracted_sources", sa["retraction_status_breakdown_scope"])
        self.assertEqual(sa["presented_retraction_status_breakdown"], {"RETRACTED": 1, "NOT_RETRACTED": 4, "UNKNOWN": 4})
        self.assertEqual(sa["candidates_retraction_status_breakdown"], {"RETRACTED": 1, "NOT_RETRACTED": 4, "UNKNOWN": 5})

        ts = p["epistemic_disclaimers"]["timeout_scope"]
        self.assertIn("Cumulative Network I/O Deadline", ts)
        self.assertIn("getaddrinfo", ts)


# ==============================================================================
# SUITE G: RESILIENCE, BUDGETS, HARD POST-FETCH CUTOFF & ORPHAN CLEANUP
# ==============================================================================

class TestSuiteG_ResilienceBudgetsAndDeadlineGuards(unittest.TestCase):
    def setUp(self):
        self.allowlist = ["api.openalex.org"]
        self.policy = {
            "https_only": True,
            "allowed_ports": [443],
            "block_url_credentials": True,
            "max_redirects": 2,
            "max_response_bytes": 1024,
            "request_timeout_sec": 5,
            "max_dns_records": 16,
        }
        self.pub_dns = lambda h, p: ["93.184.216.34"]

    def test_G01_http_429_500_oversized_and_redirect_loop_handled_cleanly(self):
        with self.assertRaises(es.ResourceLimitError):
            es.safe_fetch_bytes("https://api.openalex.org/w", self.allowlist, self.policy, self.pub_dns, lambda u, i, p, h: (429, {}, b"slow down"))
        with self.assertRaises(es.ResourceLimitError):
            es.safe_fetch_bytes("https://api.openalex.org/w", self.allowlist, self.policy, self.pub_dns, lambda u, i, p, h: (500, {}, b"err"))
        with self.assertRaises(es.ResourceLimitError):
            es.safe_fetch_bytes("https://api.openalex.org/w", self.allowlist, self.policy, self.pub_dns, lambda u, i, p, h: (200, {}, b"X" * 2048))
        with self.assertRaises(es.ResourceLimitError):
            es.safe_fetch_bytes("https://api.openalex.org/a", self.allowlist, self.policy, self.pub_dns, lambda u, i, p, h: (302, {"location": "https://api.openalex.org/a"}, b""))

    def test_G02_live_lock_blocks_parallel_run_and_stale_lock_recovers_with_audit(self):
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "etgar_scout.lock"
            l1 = es.CrashSafeLock(lock_path, "RUN-1")
            l1.acquire()
            orig_ino = lock_path.stat().st_ino
            try:
                l2 = es.CrashSafeLock(lock_path, "RUN-2")
                with self.assertRaises(es.LockConflictError):
                    l2.acquire()
            finally:
                l1.release()

            # Lock file persists (never unlinked); seed stale ACTIVE metadata from crashed run
            lock_path.write_bytes(
                b" " + json.dumps({"state": "ACTIVE", "pid": 999999, "run_id": "CRASHED-RUN", "started_at": "2026-01-01T00:00:00Z"}).encode("utf-8")
            )
            l3 = es.CrashSafeLock(lock_path, "RUN-3")
            rec = l3.acquire()
            try:
                self.assertIsNotNone(rec)
                self.assertEqual(rec["event"], "STALE_LOCK_RECOVERED")
                self.assertEqual(rec["previous_lock"]["run_id"], "CRASHED-RUN")
                self.assertEqual(lock_path.stat().st_ino, orig_ino)
            finally:
                l3.release()
            self.assertTrue(lock_path.exists())

    def test_G03_atomic_write_no_silent_overwrite_and_corrupt_xml_safe(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "brief.json"
            es.atomic_write_bytes(target, b'{"v":1}\n', overwrite=False)
            with self.assertRaises(FileExistsError):
                es.atomic_write_bytes(target, b'{"v":2}\n', overwrite=False)
            self.assertEqual(target.read_bytes(), b'{"v":1}\n')

        with self.assertRaises(Exception):
            es.parse_rss_response(b"<rss><broken><item>", {"id": "rss", "name": "RSS"}, "https://example.com", "2026-11-29")

    def test_G04_collection_budget_enforcement_athena_simulation(self):
        base_cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        call_counter = {"n": 0}

        def mock_fetcher_returns_12(src_meta, q, allowlist, policy, fetched_at, cap, timeout_override=None, retraction_checker=None):
            call_counter["n"] += 1
            batch = []
            for j in range(12):
                raw = f"Title {call_counter['n']}-{j}\n\nBody text for candidate {call_counter['n']}-{j} from {src_meta['id']}."
                batch.append({
                    "original_url": f"https://{src_meta['domain']}/item/{call_counter['n']}-{j}",
                    "final_url": f"https://{src_meta['domain']}/item/{call_counter['n']}-{j}",
                    "fetched_at": fetched_at, "source_id": src_meta["id"],
                    "source_title": f"Title {call_counter['n']}-{j}", "publisher": src_meta["id"],
                    "source_type": src_meta["source_type"], "publication_date": "2026-11-29",
                    "doi": "", "pmid": "", "is_retracted": False, "retraction_status": "UNKNOWN",
                    "raw_text": raw, "raw_content_sha256": es.sha256_text_utf8(raw),
                    "extractor_version": es.EXTRACTOR_VERSION,
                })
            return batch, None

        cfg1 = copy.deepcopy(base_cfg)
        cfg1["network_policy"]["max_sources_per_run"] = 1
        cfg1["network_policy"]["max_items_per_source"] = 12
        cfg1["network_policy"]["max_total_candidates"] = 80
        cfg1["network_policy"]["per_domain_delay_sec"] = 0
        cands1, cov1, bud1 = es.collect_live_candidates(cfg1, "2026-11-29T00:00:00Z", fetcher=mock_fetcher_returns_12, sleep_fn=lambda s: None)
        self.assertEqual(bud1["sources_used_count"], 1)
        self.assertEqual(sum(len(v) for v in cands1.values()), 12)
        self.assertEqual(bud1["total_candidates_collected"], 12)
        errors1 = {e.get("error") for e in cov1 if e.get("error")}
        self.assertIn("BUDGET_MAX_SOURCES_REACHED", errors1)
        self.assertIn("BUDGET_MAX_ITEMS_FOR_SOURCE_REACHED", errors1)

        cfg2 = copy.deepcopy(base_cfg)
        cfg2["network_policy"]["max_sources_per_run"] = 4
        cfg2["network_policy"]["max_items_per_source"] = 50
        cfg2["network_policy"]["max_total_candidates"] = 25
        cfg2["network_policy"]["per_domain_delay_sec"] = 0
        cands2, cov2, bud2 = es.collect_live_candidates(cfg2, "2026-11-29T00:00:00Z", fetcher=mock_fetcher_returns_12, sleep_fn=lambda s: None)
        self.assertEqual(sum(len(v) for v in cands2.values()), 25)
        self.assertEqual(bud2["total_candidates_collected"], 25)
        self.assertIn("BUDGET_MAX_TOTAL_CANDIDATES_REACHED", {e.get("error") for e in cov2 if e.get("error")})

    def test_G05_config_single_source_of_truth_and_version_alignment(self):
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        self.assertEqual(cfg["config_version"], es.SCRIPT_VERSION)
        self.assertIn(es.SCRIPT_VERSION, cfg["network_policy"]["user_agent"])
        self.assertNotIn("max_selected_per_track", cfg["network_policy"])

        bad_cfg = copy.deepcopy(cfg)
        bad_cfg["network_policy"]["max_selected_per_track"] = 5
        with self.assertRaises(es.ConfigValidationError):
            es.validate_config(bad_cfg)

    def test_G06_deadline_checked_before_and_after_rate_limit_sleep(self):
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        cfg["network_policy"]["total_run_timeout_sec"] = 5.0
        cfg["network_policy"]["request_timeout_sec"] = 12.0
        cfg["network_policy"]["per_domain_delay_sec"] = 2.0

        clock = {"t": 100.0}
        seen_timeouts = []
        sleeps = []

        def fake_clock():
            return clock["t"]

        def fake_sleep(sec):
            sleeps.append(sec)
            clock["t"] += sec

        def mock_fetch(src_meta, q, allowlist, policy, fetched_at, cap, timeout_override=None, retraction_checker=None):
            seen_timeouts.append(timeout_override)
            clock["t"] += 3.5
            return [], None

        _c, cov, _bud = es.collect_live_candidates(
            cfg, "2026-11-29T00:00:00Z",
            fetcher=mock_fetch, sleep_fn=fake_sleep, clock_fn=fake_clock,
        )
        self.assertAlmostEqual(seen_timeouts[0], 5.0, places=2)
        self.assertEqual(len(sleeps), 0)
        self.assertIn("TOTAL_RUN_TIMEOUT_REACHED_BEFORE_RATE_LIMIT_SLEEP", {e.get("error") for e in cov if e.get("error")})

        cfg_b = copy.deepcopy(cfg)
        cfg_b["network_policy"]["total_run_timeout_sec"] = 5.0
        cfg_b["network_policy"]["per_domain_delay_sec"] = 1.0
        clock_b = {"t": 200.0}
        calls_b = {"n": 0}
        def overshoot_sleep(sec):
            clock_b["t"] += sec + 2.5
        def fast_fetch(src_meta, q, allowlist, policy, fetched_at, cap, timeout_override=None, retraction_checker=None):
            calls_b["n"] += 1
            clock_b["t"] += 3.0
            return [], None
        _cb, cov_b, _bb = es.collect_live_candidates(
            cfg_b, "2026-11-29T00:00:00Z",
            fetcher=fast_fetch, sleep_fn=overshoot_sleep, clock_fn=lambda: clock_b["t"],
        )
        self.assertEqual(calls_b["n"], 1)
        self.assertIn("TOTAL_RUN_TIMEOUT_REACHED_AFTER_RATE_LIMIT_SLEEP", {e.get("error") for e in cov_b if e.get("error")})

    def test_G07_post_fetch_hard_deadline_cutoff_and_run_scout_orphan_cleanup(self):
        """V36.0.3 integration: late fetcher items are DROPPED after deadline, and run_scout cleans orphan temps under lock."""
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        cfg["network_policy"]["total_run_timeout_sec"] = 2.0
        cfg["network_policy"]["per_domain_delay_sec"] = 0
        clock = {"t": 100.0}

        def slow_fetcher(src_meta, q, allowlist, policy, fetched_at, cap, timeout_override=None, retraction_checker=None):
            clock["t"] += 5.0  # Crosses deadline (102.0) during fetch!
            return [{
                "original_url": "https://api.openalex.org/works/LATE1", "final_url": "https://api.openalex.org/works/LATE1",
                "fetched_at": fetched_at, "source_id": src_meta["id"], "source_title": "Late item after deadline",
                "publisher": "OpenAlex", "source_type": "academic_article", "publication_date": "2026-11-29",
                "doi": "", "pmid": "", "is_retracted": False, "retraction_status": "NOT_RETRACTED",
                "raw_text": "Late item body that arrived well after total_run_timeout_sec expired.",
                "raw_content_sha256": es.sha256_text_utf8("late"), "extractor_version": es.EXTRACTOR_VERSION,
            }], None

        cands, cov, bud = es.collect_live_candidates(
            cfg, "2026-11-29T00:00:00Z", fetcher=slow_fetcher, clock_fn=lambda: clock["t"], sleep_fn=lambda s: None
        )
        self.assertEqual(bud["total_candidates_collected"], 0)
        self.assertEqual(sum(len(v) for v in cands.values()), 0)
        self.assertTrue(any(e.get("error") == "TOTAL_RUN_TIMEOUT_EXCEEDED_DURING_FETCH" and e.get("dropped_by_timeout") == 1 for e in cov))

        # run_scout cleans orphan .tmp.<pid>.<16hex> files under active lock and records them in payload
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            orphan = tdp / ".etgar_briefing_old.json.tmp.4242.0123456789abcdef"
            orphan.write_bytes(b"stale-temp")
            cfg_local = copy.deepcopy(cfg)
            cfg_local["output_dir"] = td
            cfg_p = tdp / "cfg.json"
            cfg_p.write_text(json.dumps(cfg_local), encoding="utf-8")

            _jp, _sp, _hp, doc = es.run_scout(cfg_p, demo_mode=True)
            self.assertFalse(orphan.exists())
            self.assertEqual(doc["payload"]["orphan_temp_cleanup"], [orphan.name])
            self.assertTrue((tdp / "etgar_scout.lock").exists())


# ==============================================================================
# SUITE H: DEADLINE SOCKET & CUMULATIVE NETWORK I/O DEADLINE (INTEGRATED IN SCOUT)
# ==============================================================================

class TestSuiteH_DeadlineSocketAndCumulativeIO(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl_bin = shutil.which("openssl")
        cls.td = tempfile.TemporaryDirectory()
        cls.tdp = Path(cls.td.name)
        cls.key_path = cls.tdp / "srv.key"
        cls.crt_path = cls.tdp / "srv.crt"
        cls.bad_key = cls.tdp / "bad.key"
        cls.bad_crt = cls.tdp / "bad.crt"
        if cls.openssl_bin:
            for k, c, san in [
                (cls.key_path, cls.crt_path, "DNS:api.openalex.org"),
                (cls.bad_key, cls.bad_crt, "DNS:wrong.example.org"),
            ]:
                proc = subprocess.run(
                    [
                        cls.openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(k), "-out", str(c),
                        "-days", "1", "-subj", "/CN=test.local",
                        "-addext", f"subjectAltName={san}",
                    ],
                    capture_output=True, text=True,
                )
                assert proc.returncode == 0, proc.stderr

    @classmethod
    def tearDownClass(cls):
        cls.td.cleanup()

    def _start_tls_server(self, handler_fn, accept_count: int = 1, key_path=None, crt_path=None):
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.load_cert_chain(certfile=str(crt_path or self.crt_path), keyfile=str(key_path or self.key_path))
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)

        def _worker():
            try:
                for _ in range(accept_count):
                    try:
                        srv.settimeout(5.0)
                        raw_c, _ = srv.accept()
                    except socket.timeout:
                        break
                    try:
                        handler_fn(raw_c, srv_ctx)
                    except Exception:
                        pass
                    finally:
                        try:
                            raw_c.close()
                        except OSError:
                            pass
            finally:
                srv.close()

        th = threading.Thread(target=_worker, daemon=True)
        th.start()
        return port, th

    def _local_policy(self, port: int):
        return {
            "https_only": True,
            "allowed_ports": [port],
            "block_url_credentials": True,
            "max_redirects": 3,
            "max_response_bytes": 65536,
            "request_timeout_sec": 5,
            "max_dns_records": 16,
        }

    def test_H01_want_read_and_want_write_on_both_read_and_write_plus_partial_writes(self):
        s_cli, s_srv = socket.socketpair()
        try:
            s_srv.sendall(b"HELLO_WORLD_12345X")
            scripted = _ScriptedWantSocket(
                s_cli,
                read_faults=[ssl.SSLWantReadError(), ssl.SSLWantWriteError()],
                write_faults=[ssl.SSLWantWriteError(), ssl.SSLWantReadError()],
                max_write_chunk=3,
            )
            ds = es.DeadlineSocket(scripted, deadline=time.monotonic() + 2.0)
            try:
                self.assertEqual(ds.recv(17), b"HELLO_WORLD_12345")
                payload = b"PARTIAL_WRITE_TEST_PAYLOAD"
                ds.sendall(payload)
                s_srv.settimeout(2.0)
                recvd = b""
                while len(recvd) < len(payload):
                    recvd += s_srv.recv(64)
                self.assertEqual(recvd, payload)
            finally:
                ds.close()
        finally:
            s_srv.close()

        s_cli2, s_srv2 = socket.socketpair()
        try:
            scripted2 = _ScriptedWantSocket(s_cli2, write_faults=[ssl.SSLWantReadError()])
            t0 = time.monotonic()
            ds2 = es.DeadlineSocket(scripted2, deadline=t0 + 0.30)
            try:
                with self.assertRaises(es.DeadlineExceededError):
                    ds2.sendall(b"STALLED_WRITE")
                self.assertLess(time.monotonic() - t0, 0.80)
                self.assertTrue(scripted2.closed)
            finally:
                ds2.close()
        finally:
            s_srv2.close()

    def test_H02_makefile_refcount_no_premature_close_and_no_fd_leak(self):
        s_cli, s_srv = socket.socketpair()
        try:
            s_srv.sendall(b"LINE1\nLINE2\n")
            scripted = _ScriptedWantSocket(s_cli)
            ds = es.DeadlineSocket(scripted, deadline=time.monotonic() + 2.0)
            fp = ds.makefile("rb")
            self.assertEqual(fp.readline(), b"LINE1\n")
            ds.close()
            self.assertFalse(scripted.closed)
            self.assertEqual(fp.readline(), b"LINE2\n")
            fp.close()
            self.assertTrue(scripted.closed)
        finally:
            s_srv.close()

        s_cli2, s_srv2 = socket.socketpair()
        try:
            s_srv2.sendall(b"PING")
            scripted2 = _ScriptedWantSocket(s_cli2)
            ds2 = es.DeadlineSocket(scripted2, deadline=time.monotonic() + 2.0)
            fp2 = ds2.makefile("rb")
            fp2.close()
            self.assertFalse(scripted2.closed)
            self.assertEqual(ds2.recv(4), b"PING")
            ds2.close()
            self.assertTrue(scripted2.closed)
        finally:
            s_srv2.close()

    def test_H03_live_tls_ssl_pending_plaintext_drained_without_selector_hang(self):
        if not self.openssl_bin:
            self.skipTest("openssl unavailable")
        big_blob = b"A" * 12000

        def _handler(raw_c, srv_ctx):
            with srv_ctx.wrap_socket(raw_c, server_side=True) as tls_c:
                tls_c.sendall(big_blob)
                time.sleep(2.0)

        port, th = self._start_tls_server(_handler)
        try:
            deadline = time.monotonic() + 0.8
            raw = es.connect_tcp_with_deadline("127.0.0.1", port, deadline)
            ctx = ssl.create_default_context(cafile=str(self.crt_path))
            ssl_s = ctx.wrap_socket(raw, server_hostname="api.openalex.org", do_handshake_on_connect=False)
            ds = es.DeadlineSocket(ssl_s, deadline)
            try:
                ds.do_handshake()
                first = ds.recv(64)
                self.assertEqual(first, b"A" * 64)
                self.assertGreater(ds.pending(), 0)
                t0 = time.monotonic()
                collected = bytearray(first)
                while len(collected) < len(big_blob):
                    collected.extend(ds.recv(1024))
                self.assertEqual(bytes(collected), big_blob)
                self.assertLess(time.monotonic() - t0, 0.35)
            finally:
                ds.force_close()
        finally:
            th.join(timeout=3.0)

    def test_H04_live_tls_slow_drip_body_content_length_and_chunked_via_safe_fetch_bytes(self):
        if not self.openssl_bin:
            self.skipTest("openssl unavailable")
        for mode in ("content_length", "chunked"):
            with self.subTest(mode=mode):
                def _handler(raw_c, srv_ctx, m=mode):
                    with srv_ctx.wrap_socket(raw_c, server_side=True) as tls_c:
                        tls_c.recv(2048)
                        if m == "content_length":
                            tls_c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 320\r\nConnection: close\r\n\r\n")
                            for _ in range(20):
                                time.sleep(0.12)
                                tls_c.sendall(b"0123456789abcdef")
                        else:
                            tls_c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                            for _ in range(20):
                                time.sleep(0.12)
                                tls_c.sendall(b"10\r\n0123456789abcdef\r\n")
                            tls_c.sendall(b"0\r\n\r\n")

                port, th = self._start_tls_server(_handler)
                ctx = ssl.create_default_context(cafile=str(self.crt_path))
                t0 = time.monotonic()
                with mock.patch.object(es, "is_public_ip", return_value=True):
                    with self.assertRaises(es.DeadlineExceededError):
                        es.safe_fetch_bytes(
                            f"https://api.openalex.org:{port}/drip",
                            ["api.openalex.org"],
                            self._local_policy(port),
                            dns_resolver=lambda h, p: ["127.0.0.1"],
                            timeout_override=0.55,
                            ssl_context=ctx,
                        )
                self.assertLess(time.monotonic() - t0, 1.15)
                th.join(timeout=3.0)

    def test_H05_live_tls_slow_drip_headers_via_safe_fetch_bytes(self):
        if not self.openssl_bin:
            self.skipTest("openssl unavailable")

        def _handler(raw_c, srv_ctx):
            with srv_ctx.wrap_socket(raw_c, server_side=True) as tls_c:
                tls_c.recv(2048)
                tls_c.sendall(b"HTTP/1.1 200 OK\r\n")
                for i in range(25):
                    time.sleep(0.10)
                    tls_c.sendall(f"X-Slow-{i}: value\r\n".encode("ascii"))
                tls_c.sendall(b"Content-Length: 2\r\n\r\nOK")

        port, th = self._start_tls_server(_handler)
        ctx = ssl.create_default_context(cafile=str(self.crt_path))
        t0 = time.monotonic()
        with mock.patch.object(es, "is_public_ip", return_value=True):
            with self.assertRaises(es.DeadlineExceededError):
                es.safe_fetch_bytes(
                    f"https://api.openalex.org:{port}/slow-hdr",
                    ["api.openalex.org"],
                    self._local_policy(port),
                    dns_resolver=lambda h, p: ["127.0.0.1"],
                    timeout_override=0.50,
                    ssl_context=ctx,
                )
        self.assertLess(time.monotonic() - t0, 1.10)
        th.join(timeout=3.0)

    def test_H06_live_tls_multi_hop_redirect_via_real_safe_fetch_bytes(self):
        if not self.openssl_bin:
            self.skipTest("openssl unavailable")

        def _redirect_handler(raw_c, srv_ctx):
            with srv_ctx.wrap_socket(raw_c, server_side=True) as tls_c:
                req = tls_c.recv(2048)
                time.sleep(0.35)
                if b"GET /hop1" in req:
                    tls_c.sendall(b"HTTP/1.1 302 Found\r\nLocation: /hop2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                else:
                    tls_c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nDONE")

        port1, th1 = self._start_tls_server(_redirect_handler, accept_count=2)
        ctx = ssl.create_default_context(cafile=str(self.crt_path))
        t0 = time.monotonic()
        with mock.patch.object(es, "is_public_ip", return_value=True):
            with self.assertRaises(es.DeadlineExceededError):
                es.safe_fetch_bytes(
                    f"https://api.openalex.org:{port1}/hop1",
                    ["api.openalex.org"],
                    self._local_policy(port1),
                    dns_resolver=lambda h, p: ["127.0.0.1"],
                    timeout_override=0.55,
                    ssl_context=ctx,
                )
        self.assertLess(time.monotonic() - t0, 1.15)
        th1.join(timeout=3.0)

        port2, th2 = self._start_tls_server(_redirect_handler, accept_count=2)
        with mock.patch.object(es, "is_public_ip", return_value=True):
            final_u, status, body = es.safe_fetch_bytes(
                f"https://api.openalex.org:{port2}/hop1",
                ["api.openalex.org"],
                self._local_policy(port2),
                dns_resolver=lambda h, p: ["127.0.0.1"],
                timeout_override=2.0,
                ssl_context=ctx,
            )
        self.assertEqual(status, 200)
        self.assertTrue(final_u.endswith("/hop2"))
        self.assertEqual(body, b"DONE")
        th2.join(timeout=3.0)

    def test_H07_handshake_failures_cert_protocol_and_stalled_leave_zero_fd_leaks(self):
        if not self.openssl_bin:
            self.skipTest("openssl unavailable")

        def _bad_cert_handler(raw_c, srv_ctx):
            try:
                with srv_ctx.wrap_socket(raw_c, server_side=True):
                    pass
            except ssl.SSLError:
                pass

        def _protocol_err_handler(raw_c, _srv_ctx):
            raw_c.recv(1024)
            raw_c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\nNot TLS!")

        def _silent_handler(raw_c, _srv_ctx):
            time.sleep(1.5)

        fd_before = _open_fd_count()

        p1, th1 = self._start_tls_server(_bad_cert_handler, key_path=self.bad_key, crt_path=self.bad_crt)
        ctx_bad = ssl.create_default_context(cafile=str(self.bad_crt))
        c1 = es.PinnedHTTPSConnection("api.openalex.org", "127.0.0.1", p1, timeout=2.0, context=ctx_bad)
        with self.assertRaises(ssl.SSLCertVerificationError):
            c1.connect()
        c1.close()
        th1.join(timeout=3.0)

        p2, th2 = self._start_tls_server(_protocol_err_handler)
        ctx_ok = ssl.create_default_context(cafile=str(self.crt_path))
        c2 = es.PinnedHTTPSConnection("api.openalex.org", "127.0.0.1", p2, timeout=2.0, context=ctx_ok)
        with self.assertRaises(ssl.SSLError):
            c2.connect()
        c2.close()
        th2.join(timeout=3.0)

        p3, th3 = self._start_tls_server(_silent_handler)
        c3 = es.PinnedHTTPSConnection("api.openalex.org", "127.0.0.1", p3, timeout=0.35, context=ctx_ok)
        with self.assertRaises(es.DeadlineExceededError):
            c3.connect()
        c3.close()
        th3.join(timeout=3.0)

        fd_after = _open_fd_count()
        if fd_before >= 0:
            self.assertEqual(fd_after, fd_before, f"FD leak detected: before={fd_before}, after={fd_after}")

    def test_H08_full_http_response_lifecycle_and_zero_fd_leak(self):
        if not self.openssl_bin:
            self.skipTest("openssl unavailable")

        def _ok_handler(raw_c, srv_ctx):
            with srv_ctx.wrap_socket(raw_c, server_side=True) as tls_c:
                tls_c.recv(2048)
                tls_c.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"X-Etgar-Test: verified\r\n"
                    b"Content-Length: 19\r\n"
                    b"Connection: close\r\n\r\n"
                    b'{"lifecycle":"ok!"}'
                )

        fd_before = _open_fd_count()
        port, th = self._start_tls_server(_ok_handler)
        ctx = ssl.create_default_context(cafile=str(self.crt_path))
        conn = es.PinnedHTTPSConnection("api.openalex.org", "127.0.0.1", port, timeout=2.0, context=ctx)
        resp = None
        ds_ref = None
        try:
            conn.request("GET", "/ok", headers={"Host": "api.openalex.org", "Connection": "close"})
            ds_ref = conn.sock
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.getheader("X-Etgar-Test"), "verified")
            chunks = []
            while True:
                c = resp.read1(8)
                if not c:
                    break
                chunks.append(c)
            self.assertEqual(b"".join(chunks), b'{"lifecycle":"ok!"}')
        finally:
            if resp is not None:
                resp.close()
            conn.close()
        th.join(timeout=3.0)

        self.assertIsNotNone(ds_ref)
        self.assertTrue(ds_ref._real_closed)
        self.assertEqual(ds_ref._io_refs, 0)
        fd_after = _open_fd_count()
        if fd_before >= 0:
            self.assertEqual(fd_after, fd_before)

    def test_H09_caller_ssl_context_is_never_mutated(self):
        insecure_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure_ctx.check_hostname = False
        insecure_ctx.verify_mode = ssl.CERT_NONE

        with self.assertRaises(ValueError):
            es.PinnedHTTPSConnection("api.openalex.org", "127.0.0.1", 443, timeout=2.0, context=insecure_ctx)

        self.assertFalse(insecure_ctx.check_hostname)
        self.assertEqual(insecure_ctx.verify_mode, ssl.CERT_NONE)

    def test_H10_post_io_deadline_checked_after_successful_handshake_recv_and_send(self):
        s1, s1_peer = socket.socketpair()
        try:
            clk = {"t": 100.0}
            scripted = _ScriptedWantSocket(s1, on_handshake=lambda: clk.__setitem__("t", 105.0))
            ds = es.DeadlineSocket(scripted, deadline=102.0, clock_fn=lambda: clk["t"])
            with self.assertRaises(es.DeadlineExceededError):
                ds.do_handshake()
            self.assertTrue(scripted.closed)
        finally:
            s1_peer.close()

        s2, s2_peer = socket.socketpair()
        try:
            s2_peer.sendall(b"LATE_DATA")
            clk2 = {"t": 100.0}
            scripted2 = _ScriptedWantSocket(s2, on_read=lambda n: clk2.__setitem__("t", 105.0))
            ds2 = es.DeadlineSocket(scripted2, deadline=102.0, clock_fn=lambda: clk2["t"])
            with self.assertRaises(es.DeadlineExceededError):
                ds2.recv(9)
            self.assertTrue(scripted2.closed)
        finally:
            s2_peer.close()

        s3, s3_peer = socket.socketpair()
        try:
            clk3 = {"t": 100.0}
            scripted3 = _ScriptedWantSocket(s3, on_write=lambda n: clk3.__setitem__("t", 105.0))
            ds3 = es.DeadlineSocket(scripted3, deadline=102.0, clock_fn=lambda: clk3["t"])
            with self.assertRaises(es.DeadlineExceededError):
                ds3.send(b"OK")
            self.assertTrue(scripted3.closed)
        finally:
            s3_peer.close()

    def test_H11_post_body_completion_eof_after_deadline_raises_via_safe_fetch_bytes(self):
        if not self.openssl_bin:
            self.skipTest("openssl unavailable")

        def _fast_body_handler(raw_c, srv_ctx):
            with srv_ctx.wrap_socket(raw_c, server_side=True) as tls_c:
                tls_c.recv(2048)
                tls_c.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Length: 10\r\n"
                    b"Connection: close\r\n\r\n"
                    b"0123456789"
                )

        fd_before = _open_fd_count()
        port, th = self._start_tls_server(_fast_body_handler)
        ctx = ssl.create_default_context(cafile=str(self.crt_path))
        base_clock = {"t": 1000.0}
        orig_read1 = es.http.client.HTTPResponse.read1

        def _expiring_on_eof_read1(self_resp, n=-1):
            data = orig_read1(self_resp, n)
            if data == b"":
                base_clock["t"] = 1005.0
            return data

        es.http.client.HTTPResponse.read1 = _expiring_on_eof_read1
        try:
            with mock.patch.object(es, "is_public_ip", return_value=True):
                with self.assertRaises(es.DeadlineExceededError):
                    es.safe_fetch_bytes(
                        f"https://api.openalex.org:{port}/eof-late",
                        ["api.openalex.org"],
                        self._local_policy(port),
                        dns_resolver=lambda h, p: ["127.0.0.1"],
                        timeout_override=2.0,
                        clock_fn=lambda: base_clock["t"],
                        ssl_context=ctx,
                    )
        finally:
            es.http.client.HTTPResponse.read1 = orig_read1
            th.join(timeout=3.0)

        fd_after = _open_fd_count()
        if fd_before >= 0:
            self.assertEqual(fd_after, fd_before)


# ==============================================================================
# SUITE L: CRASH-SAFE KERNEL LOCK (SUBPROCESSES, SIGKILL, FORK & WINDOWS ERRORS)
# ==============================================================================

class TestSuiteL_CrashSafeLockSubprocessAndFork(unittest.TestCase):
    def test_L01_synchronized_subprocesses_stale_lock_exactly_one_wins_and_inode_persists(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "etgar_scout.lock"
            stale_body = b" " + json.dumps({"state": "ACTIVE", "pid": 999999, "run_id": "CRASHED-99"}).encode("utf-8")
            lp.write_bytes(stale_body)
            orig_ino = lp.stat().st_ino

            outputs = _run_synchronized_subprocesses(
                LOCK_RACE_WORKER,
                n_procs=2,
                extra_args_list=[[str(lp), "0.35"], [str(lp), "0.35"]],
            )
            parsed = [json.loads(out) for rc, out, err in outputs if rc == 0]
            self.assertEqual(len(parsed), 2, f"Subprocess failed: {outputs}")

            acquired = [r for r in parsed if r["status"] == "ACQUIRED"]
            blocked = [r for r in parsed if r["status"] == "BLOCKED"]
            self.assertEqual(len(acquired), 1)
            self.assertEqual(len(blocked), 1)
            self.assertTrue(acquired[0]["recovered"])
            self.assertTrue(lp.exists())
            self.assertEqual(lp.stat().st_ino, orig_ino)
            self.assertEqual(acquired[0]["ino"], orig_ino)

    def test_L02_synchronized_subprocesses_clean_lock_no_zero_byte_race(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "clean.lock"
            outputs = _run_synchronized_subprocesses(
                LOCK_RACE_WORKER,
                n_procs=3,
                extra_args_list=[[str(lp), "0.35"], [str(lp), "0.35"], [str(lp), "0.35"]],
            )
            parsed = [json.loads(out) for rc, out, err in outputs if rc == 0]
            self.assertEqual(len(parsed), 3, f"Subprocess failed: {outputs}")
            acquired = [r for r in parsed if r["status"] == "ACQUIRED"]
            blocked = [r for r in parsed if r["status"] == "BLOCKED"]
            self.assertEqual(len(acquired), 1)
            self.assertEqual(len(blocked), 2)
            self.assertFalse(acquired[0]["recovered"])
            self.assertTrue(lp.exists())

    def test_L03_real_sigkill_holder_recovered_with_same_inode(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "sigkill.lock"
            holder_code = (
                "import sys, time\n"
                "from pathlib import Path\n"
                "import etgar_scout as es\n"
                "lk = es.CrashSafeLock(Path(sys.argv[1]), 'VICTIM-RUN')\n"
                "lk.acquire()\n"
                "print('LOCKED', flush=True)\n"
                "time.sleep(30)\n"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", holder_code, str(lp)],
                cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertEqual(proc.stdout.readline().strip(), "LOCKED")
                orig_ino = lp.stat().st_ino

                with self.assertRaises(es.LockConflictError):
                    es.CrashSafeLock(lp, "PROBE-WHILE-ALIVE").acquire()

                proc.kill()
                proc.wait(timeout=5)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

            rec_lock = es.CrashSafeLock(lp, "RECOVER-RUN")
            ev = rec_lock.acquire()
            try:
                self.assertIsNotNone(ev)
                self.assertEqual(ev["event"], "STALE_LOCK_RECOVERED")
                self.assertEqual(ev["previous_lock"]["run_id"], "VICTIM-RUN")
                self.assertEqual(lp.stat().st_ino, orig_ino)
            finally:
                rec_lock.release()
            self.assertTrue(lp.exists())
            self.assertEqual(lp.stat().st_ino, orig_ino)

    def test_L04_corrupt_metadata_never_suppresses_lock_conflict(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "corrupt_meta.lock"
            holder_code = (
                "import os, sys, time\n"
                "from pathlib import Path\n"
                "import etgar_scout as es\n"
                "lp = Path(sys.argv[1])\n"
                "lk = es.CrashSafeLock(lp, 'CORRUPT-META-HOLDER')\n"
                "lk.acquire()\n"
                "os.lseek(lk._fd, 1, os.SEEK_SET)\n"
                "os.write(lk._fd, b'{PARTIAL_CORRUPT_JSON')\n"
                "os.ftruncate(lk._fd, 22)\n"
                "print('CORRUPTED_AND_LOCKED', flush=True)\n"
                "time.sleep(10)\n"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", holder_code, str(lp)],
                cwd=str(HERE), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                self.assertEqual(proc.stdout.readline().strip(), "CORRUPTED_AND_LOCKED")
                with self.assertRaises(es.LockConflictError):
                    es.CrashSafeLock(lp, "CONTENDER").acquire()
            finally:
                proc.kill()
                proc.wait(timeout=5)

    @unittest.skipIf(os.name == "nt" or not hasattr(os, "fork"), "POSIX os.fork() test")
    def test_L05_posix_fork_child_isolation_and_single_hook_registration(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "fork.lock"

            for i in range(5):
                lk_tmp = es.CrashSafeLock(lp, f"CYCLE-{i}")
                lk_tmp.acquire()
                lk_tmp.release()
            self.assertEqual(es._FORK_HOOK_REG_COUNT, 1)

            parent_lock = es.CrashSafeLock(lp, "PARENT-A")
            parent_lock.acquire()
            r_pipe, w_pipe = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(r_pipe)
                try:
                    ok_cleared = (not parent_lock._acquired) and (parent_lock._fd is None)
                    parent_lock.release()
                    os.write(w_pipe, b"OK" if ok_cleared else b"FAIL")
                finally:
                    os.close(w_pipe)
                    os._exit(0)
            else:
                os.close(w_pipe)
                child_msg = os.read(r_pipe, 16)
                os.close(r_pipe)
                os.waitpid(pid, 0)
                self.assertEqual(child_msg, b"OK")

                probe_script = (
                    "import sys\nfrom pathlib import Path\nimport etgar_scout as es\n"
                    "try:\n    es.CrashSafeLock(Path(sys.argv[1]), 'THIRD').acquire()\n    print('ACQUIRED')\n"
                    "except es.LockConflictError:\n    print('BLOCKED')\n"
                )
                res = subprocess.run([sys.executable, "-c", probe_script, str(lp)], cwd=str(HERE), capture_output=True, text=True)
                self.assertEqual(res.stdout.strip(), "BLOCKED")
                parent_lock.release()

            lp_b = Path(td) / "fork_hostage.lock"
            hostage_script = (
                "import os, sys, time\nfrom pathlib import Path\nimport etgar_scout as es\n"
                "lp = Path(sys.argv[1])\n"
                "lk = es.CrashSafeLock(lp, 'FORK-PARENT')\n"
                "lk.acquire()\n"
                "cpid = os.fork()\n"
                "if cpid == 0:\n"
                "    time.sleep(1.5)\n"
                "    os._exit(0)\n"
                "print(str(cpid), flush=True)\n"
                "os._exit(0)\n"
            )
            p_host = subprocess.run([sys.executable, "-c", hostage_script, str(lp_b)], cwd=str(HERE), capture_output=True, text=True)
            self.assertEqual(p_host.returncode, 0, p_host.stderr)
            grandchild_pid = int(p_host.stdout.strip())
            t0 = time.monotonic()
            lk_after = es.CrashSafeLock(lp_b, "AFTER-PARENT-EXIT")
            ev = lk_after.acquire()
            try:
                self.assertIsNotNone(ev)
                self.assertEqual(ev["event"], "STALE_LOCK_RECOVERED")
                self.assertLess(time.monotonic() - t0, 0.4)
            finally:
                lk_after.release()
                try:
                    os.kill(grandchild_pid, 9)
                except OSError:
                    pass

    def test_L06_windows_lock_error_discrimination_contention_vs_system_errors(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "win_err.lock"
            lp.write_bytes(b" {}")
            lk = es.CrashSafeLock(lp, "WIN-ERR-TEST")
            fake_msvcrt = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=None)

            contention_cases = [
                PermissionError(errno.EACCES, "Permission denied"),
                OSError(getattr(errno, "EDEADLOCK", 36), "Resource deadlock avoided"),
                _make_win_oserror(33, errno.EACCES, "ERROR_LOCK_VIOLATION"),
                _make_win_oserror(32, errno.EACCES, "ERROR_SHARING_VIOLATION"),
            ]
            for exc in contention_cases:
                with self.subTest(contention=repr(exc)):
                    fake_msvcrt.locking = mock.Mock(side_effect=exc)
                    with mock.patch.object(es, "msvcrt", fake_msvcrt), mock.patch.object(es, "_is_windows", return_value=True):
                        with self.assertRaises(es.LockConflictError):
                            lk.acquire()

            system_error_cases = [
                OSError(errno.EBADF, "Bad file descriptor"),
                OSError(errno.EIO, "Input/output error"),
                OSError(errno.ENOSPC, "No space left on device"),
                OSError(errno.EINVAL, "Invalid argument"),
                _make_win_oserror(5, errno.EACCES, "ERROR_ACCESS_DENIED (ACL)"),
            ]
            for exc in system_error_cases:
                with self.subTest(system_error=repr(exc)):
                    fake_msvcrt.locking = mock.Mock(side_effect=exc)
                    with mock.patch.object(es, "msvcrt", fake_msvcrt), mock.patch.object(es, "_is_windows", return_value=True):
                        with self.assertRaises(OSError) as ctx:
                            lk.acquire()
                        self.assertNotIsInstance(ctx.exception, es.LockConflictError)

    def test_L07_write_metadata_locked_uses_write_all_loop_for_partial_writes(self):
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "partial_meta.lock"
            fd = os.open(str(lp), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                real_write = os.write
                write_calls = [0]

                def partial_write(fdesc, buf):
                    if fdesc == fd:
                        write_calls[0] += 1
                        return real_write(fdesc, bytes(buf)[:3])
                    return real_write(fdesc, buf)

                record = {"state": "ACTIVE", "pid": 12345, "run_id": "PARTIAL-WRITE-CHECK"}
                with mock.patch("os.write", side_effect=partial_write):
                    es._write_metadata_locked(fd, record)

                self.assertGreater(write_calls[0], 10)
                parsed, non_empty = es._read_metadata_best_effort(fd)
                self.assertTrue(non_empty)
                self.assertEqual(parsed, record)

                with mock.patch("os.write", return_value=0):
                    with self.assertRaises(OSError):
                        es._write_metadata_locked(fd, record)
            finally:
                os.close(fd)


# ==============================================================================
# SUITE W: FAIL-CLOSED ATOMIC WRITE, WINDOWS FALLBACK & ORPHAN CLEANUP
# ==============================================================================

class TestSuiteW_AtomicWriteAndOrphanCleanup(unittest.TestCase):
    def test_W01_four_synchronized_subprocesses_race_overwrite_false(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "daily_briefing.json"
            outputs = _run_synchronized_subprocesses(
                ATOMIC_RACE_WORKER,
                n_procs=4,
                extra_args_list=[[str(target)] for _ in range(4)],
            )
            parsed = [json.loads(out) for rc, out, err in outputs if rc == 0]
            self.assertEqual(len(parsed), 4, f"Subprocess failed: {outputs}")

            winners = [r for r in parsed if r["status"] == "WROTE"]
            losers = [r for r in parsed if r["status"] == "EXISTS"]
            self.assertEqual(len(winners), 1)
            self.assertEqual(len(losers), 3)

            win_idx = winners[0]["idx"]
            expected = f"WINNER_PAYLOAD_FROM_PROC_{win_idx}_" + ("X" * 4096)
            self.assertEqual(target.read_text(encoding="utf-8"), expected)

            leftover = [p.name for p in Path(td).iterdir() if ".tmp." in p.name]
            self.assertEqual(leftover, [])

    def test_W02_fail_closed_on_unsupported_hardlinks_and_no_fallback_on_permission_error(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "out.json"

            if os.name != "nt":
                with mock.patch("os.link", side_effect=OSError(errno.EOPNOTSUPP, "hard links unsupported")):
                    with self.assertRaises(es.AtomicPublishUnsupportedError):
                        es.atomic_write_bytes(target, b"DATA", overwrite=False)
                self.assertFalse(target.exists())
                self.assertEqual(list(Path(td).iterdir()), [])

            perm_err = PermissionError(errno.EACCES, "Access denied")
            with mock.patch("os.link", side_effect=perm_err), mock.patch("os.rename") as mock_rename:
                with self.assertRaises(PermissionError):
                    es.atomic_write_bytes(target, b"DATA", overwrite=False)
                mock_rename.assert_not_called()
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(td).iterdir()), [])

    def test_W03_publish_success_separated_from_temp_cleanup_failure(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "published.json"
            warnings = []
            with mock.patch("os.unlink", side_effect=PermissionError("transient AV lock on tmp")):
                res_path = es.atomic_write_bytes(
                    target, b"DURABLE_CONTENT", overwrite=False, on_cleanup_warning=warnings.append
                )
            self.assertEqual(res_path, target)
            self.assertEqual(target.read_bytes(), b"DURABLE_CONTENT")
            self.assertEqual(len(warnings), 1)
            self.assertIn("NON_FATAL_TEMP_CLEANUP_WARNING", warnings[0])

    def test_W04_cleanup_orphan_temps_requires_active_lock(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            lp = tdp / "etgar_scout.lock"
            orphan = tdp / ".brief.json.tmp.99999.0123456789abcdef"
            real_file = tdp / "brief.json"
            orphan.write_bytes(b"leftover")
            real_file.write_bytes(b"real")

            lk = es.CrashSafeLock(lp, "CLEANUP-RUN")
            with self.assertRaises(es.LockRequiredError):
                es.cleanup_orphan_temps(tdp, lk)
            self.assertTrue(orphan.exists())

            with lk:
                cleaned = es.cleanup_orphan_temps(tdp, lk)
            self.assertEqual(cleaned, [orphan.name])
            self.assertFalse(orphan.exists())
            self.assertTrue(real_file.exists())
            self.assertTrue(lp.exists())

    def test_W05_windows_fallback_inside_atomic_write_bytes_for_winerror_1_and_50(self):
        real_rename = os.rename

        def win_semantics_rename(src: str, dst: str) -> None:
            if os.path.exists(dst):
                raise FileExistsError(errno.EEXIST, "File exists (Windows os.rename)", dst)
            real_rename(src, dst)

        for winerr_code in (1, 50):
            with self.subTest(winerror=winerr_code):
                with tempfile.TemporaryDirectory() as td:
                    tdp = Path(td)
                    target = tdp / f"win_fb_{winerr_code}.json"

                    link_err = _make_win_oserror(winerr_code, errno.EINVAL, f"hardlink unsupported winerror={winerr_code}")
                    with (
                        mock.patch.object(es, "_is_windows", return_value=True),
                        mock.patch("os.link", side_effect=link_err) as m_link,
                        mock.patch("os.rename", side_effect=win_semantics_rename) as m_rename,
                    ):
                        res = es.atomic_write_bytes(target, f"WIN_DATA_{winerr_code}".encode("utf-8"), overwrite=False)
                    self.assertEqual(res, target)
                    self.assertEqual(target.read_bytes(), f"WIN_DATA_{winerr_code}".encode("utf-8"))
                    m_link.assert_called_once()
                    m_rename.assert_called_once()
                    self.assertEqual([p.name for p in tdp.iterdir() if ".tmp." in p.name], [])

                    orig_exists = Path.exists
                    injected = {"done": False}

                    def race_exists(self_path: Path) -> bool:
                        if self_path == target and not injected["done"]:
                            injected["done"] = True
                            return False
                        return orig_exists(self_path)

                    with (
                        mock.patch.object(es, "_is_windows", return_value=True),
                        mock.patch.object(Path, "exists", race_exists),
                        mock.patch("os.link", side_effect=link_err),
                        mock.patch("os.rename", side_effect=win_semantics_rename) as m_rename2,
                    ):
                        with self.assertRaises(FileExistsError):
                            es.atomic_write_bytes(target, b"MUST_NOT_OVERWRITE", overwrite=False)
                    m_rename2.assert_called_once()
                    self.assertEqual(target.read_bytes(), f"WIN_DATA_{winerr_code}".encode("utf-8"))
                    self.assertEqual([p.name for p in tdp.iterdir() if ".tmp." in p.name], [])

        for blocked_winerr in (5, 2, 183):
            with self.subTest(blocked_winerror=blocked_winerr):
                with tempfile.TemporaryDirectory() as td:
                    tdp = Path(td)
                    target = tdp / f"no_fb_{blocked_winerr}.json"
                    err_obj = _make_win_oserror(blocked_winerr, errno.EACCES, f"winerror={blocked_winerr}")
                    with (
                        mock.patch.object(es, "_is_windows", return_value=True),
                        mock.patch("os.link", side_effect=err_obj),
                        mock.patch("os.rename") as m_rename_blocked,
                    ):
                        with self.assertRaises(OSError) as ctx:
                            es.atomic_write_bytes(target, b"DATA", overwrite=False)
                    self.assertEqual(getattr(ctx.exception, "winerror", None), blocked_winerr)
                    m_rename_blocked.assert_not_called()
                    self.assertFalse(target.exists())
                    self.assertEqual(list(tdp.iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "Real Windows OS os.rename fallback verification")
    def test_W06_real_windows_atomic_write_bytes_fallback_winerror_1_and_50(self):
        for winerr_code in (1, 50):
            with self.subTest(real_win_winerror=winerr_code):
                with tempfile.TemporaryDirectory() as td:
                    tdp = Path(td)
                    target = tdp / f"real_win_{winerr_code}.json"
                    link_err = _make_win_oserror(winerr_code, errno.EINVAL, f"simulated winerror={winerr_code}")

                    with mock.patch("os.link", side_effect=link_err):
                        es.atomic_write_bytes(target, b"ORIGINAL_WIN", overwrite=False)
                    self.assertEqual(target.read_bytes(), b"ORIGINAL_WIN")

                    orig_exists = Path.exists
                    injected = {"done": False}

                    def race_exists(self_path: Path) -> bool:
                        if self_path == target and not injected["done"]:
                            injected["done"] = True
                            return False
                        return orig_exists(self_path)

                    with mock.patch.object(Path, "exists", race_exists), mock.patch("os.link", side_effect=link_err):
                        with self.assertRaises(FileExistsError):
                            es.atomic_write_bytes(target, b"OVERWRITE_ATTEMPT", overwrite=False)
                    self.assertEqual(target.read_bytes(), b"ORIGINAL_WIN")
                    self.assertEqual([p.name for p in tdp.iterdir() if ".tmp." in p.name], [])


# ==============================================================================
# SUITE P: OFFLINE HTML POLISH VERIFICATION (ZERO GOOGLE FONTS / ZERO <link>)
# ==============================================================================

class TestSuiteP_OfflineHTMLPolish(unittest.TestCase):
    def test_P01_html_has_zero_google_fonts_and_zero_external_link_tags(self):
        html_path = HERE / "science_xray_lab-v36.0.4.html"
        if not html_path.exists():
            self.skipTest("science_xray_lab-v36.0.4.html not present in this directory")
        text = html_path.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"fonts\.googleapis\.com|fonts\.gstatic\.com", text, re.I))
        self.assertIsNone(re.search(r"<link\b", text, re.I))

    def test_P02_html_script_block_has_no_premature_script_close_and_demo_hash_matches(self):
        """Regression guard: embedded BUILTIN_DEMO_BRIEFING must escape </script> so HTML5 never truncates <script>."""
        html_path = HERE / "science_xray_lab-v36.0.4.html"
        if not html_path.exists():
            self.skipTest("science_xray_lab-v36.0.4.html not present in this directory")
        text = html_path.read_text(encoding="utf-8")
        opens = list(re.finditer(r"<script\b[^>]*>", text, re.I))
        closes = list(re.finditer(r"</script\s*>", text, re.I))
        self.assertEqual(len(opens), 1, f"Expected exactly 1 <script> tag, found {len(opens)}")
        self.assertEqual(len(closes), 1, f"Expected exactly 1 </script> tag, found {len(closes)} (premature close inside JS!)")
        self.assertLess(opens[0].end(), closes[0].start())

        m_demo = re.search(r"var BUILTIN_DEMO_BRIEFING = (\{.*?\});", text)
        self.assertIsNotNone(m_demo, "BUILTIN_DEMO_BRIEFING literal missing from HTML")
        self.assertNotIn("</script", m_demo.group(1).lower())
        embedded_doc = json.loads(m_demo.group(1))
        ok, code, msg = es.verify_briefing_object(embedded_doc)
        self.assertTrue(ok, f"Embedded BUILTIN_DEMO_BRIEFING failed RFC 8785 verification ({code}): {msg}")
        hayadan_items = [it for it in embedded_doc["payload"]["items"] if it["provenance"]["source_id"] == "hayadan_rss"]
        self.assertEqual(len(hayadan_items), 1)
        self.assertIn("<script>alert(1)</script>", hayadan_items[0]["raw_text"])



    def test_P03_etgar_avatar_offline_data_uri_and_strict_csp(self):
        """V36.0.4 UI guard: Etgar avatar is embedded 100% offline as data:image/jpeg with strict img-src data:; CSP."""
        cands, cov = es.build_demo_corpus("2026-12-04T00:00:00Z")
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        payload = es.run_selection_pipeline(cands, cov, cfg, "cfgsha", "RUN-AV", "2026-12-04|av")
        brief_html = es.render_morning_briefing_html(es.build_signed_briefing(payload))
        self.assertIn("default-src 'none'; style-src 'unsafe-inline'; img-src data:;", brief_html)
        self.assertIn('src="data:image/jpeg;base64,', brief_html)
        self.assertIsNone(re.search(r'<img[^>]+src=["\']https?://', brief_html, re.I))

        html_path = HERE / "science_xray_lab-v36.0.4.html"
        if not html_path.exists():
            self.skipTest("science_xray_lab-v36.0.4.html not present in this directory")
        text = html_path.read_text(encoding="utf-8")
        self.assertIn('id="etgarAvatarImg"', text)
        self.assertIn('src="data:image/jpeg;base64,', text)
        self.assertIsNone(re.search(r'<img[^>]+src=["\']https?://', text, re.I))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    runner = unittest.TextTestRunner(verbosity=2)
    res = runner.run(suite)
    raise SystemExit(0 if res.wasSuccessful() else 1)
