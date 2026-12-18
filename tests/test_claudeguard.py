"""Comprehensive unit & integration test suite for SBClaude (public GitHub edition).

Runs completely isolated inside temporary directories — never touches host firewall,
host Desktop shortcuts, host Startup registry, or any personal directories.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import ipaddress
import json
import os
import re
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE_DIR = os.path.join(REPO_ROOT, "core")
sys.path.insert(0, CORE_DIR)

import config
import env_cleaner
import panel_server
import platform_util
import secret_store
import slot_account
import slot_audit
import slot_browser_fp
import slot_guard
import slot_mihomo
import slot_proxy
from slot_proxy import SlotProxyServer
import slot_watchdog
import subscription_store
import template_downloader


class _MockHttpProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, expected_user: str = "", expected_pass: str = ""):
        self.expected_auth = (
            "Basic " + base64.b64encode(f"{expected_user}:{expected_pass}".encode()).decode()
            if expected_user
            else ""
        )
        super().__init__(("127.0.0.1", 0), self._make_handler())

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def _make_handler(self):
        srv_ref = self

        class _H(socketserver.BaseRequestHandler):
            def handle(self):
                req = self.request
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = req.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                hdr, rest = data.split(b"\r\n\r\n", 1)
                lines = hdr.decode("latin-1").split("\r\n")
                if srv_ref.expected_auth:
                    auth_ok = any(
                        ln.lower().startswith("proxy-authorization:") and srv_ref.expected_auth in ln
                        for ln in lines[1:]
                    )
                    if not auth_ok:
                        req.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\r\n")
                        return
                method, target, ver = lines[0].split(" ", 2)
                if method == "CONNECT":
                    h, p = target.rsplit(":", 1)
                    up = socket.create_connection((h, int(p)), timeout=5)
                    req.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    if rest:
                        up.sendall(rest)
                    self._pipe(req, up)
                else:
                    u = urllib.parse.urlsplit(target)
                    h, p = u.hostname or "127.0.0.1", u.port or 80
                    rel = (u.path or "/") + (f"?{u.query}" if u.query else "")
                    up = socket.create_connection((h, p), timeout=5)
                    out = [f"{method} {rel} {ver}"] + [ln for ln in lines[1:] if not ln.lower().startswith("proxy-")]
                    up.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + rest)
                    self._pipe(req, up)

            @staticmethod
            def _pipe(a: socket.socket, b: socket.socket):
                def _cp(src, dst):
                    try:
                        while True:
                            buf = src.recv(16384)
                            if not buf:
                                break
                            dst.sendall(buf)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t = threading.Thread(target=_cp, args=(a, b), daemon=True)
                t.start()
                _cp(b, a)
                t.join(timeout=2)
                b.close()

        return _H


class _MockSocks5Proxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, expected_user: str, expected_pass: str):
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.seen_atyp: list[int] = []
        super().__init__(("127.0.0.1", 0), self._make_handler())

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    def _make_handler(self):
        srv_ref = self

        class _H(socketserver.BaseRequestHandler):
            def handle(self):
                s = self.request
                hdr = s.recv(2)
                nmethods = hdr[1]
                s.recv(nmethods)
                s.sendall(b"\x05\x02")
                _ver = s.recv(1)
                ulen = s.recv(1)[0]
                user = s.recv(ulen).decode()
                plen = s.recv(1)[0]
                pwd = s.recv(plen).decode()
                if user != srv_ref.expected_user or pwd != srv_ref.expected_pass:
                    s.sendall(b"\x01\x01")
                    return
                s.sendall(b"\x01\x00")
                req = s.recv(4)
                atyp = req[3]
                srv_ref.seen_atyp.append(atyp)
                if atyp == 1:
                    host = socket.inet_ntoa(s.recv(4))
                elif atyp == 3:
                    ln = s.recv(1)[0]
                    host = s.recv(ln).decode()
                else:
                    return
                port = struct.unpack("!H", s.recv(2))[0]
                up = socket.create_connection(("127.0.0.1" if host == "localhost" else host, port), timeout=5)
                s.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

                def _cp(src, dst):
                    try:
                        while True:
                            buf = src.recv(16384)
                            if not buf:
                                break
                            dst.sendall(buf)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t = threading.Thread(target=_cp, args=(s, up), daemon=True)
                t.start()
                _cp(up, s)
                t.join(timeout=2)
                up.close()

        return _H


class TestSBClaude(unittest.TestCase):
    def test_config_store_and_dpapi_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            sjson = os.path.join(tmp, "slots.json")
            pjson = os.path.join(tmp, "prefs.json")
            store = config.SlotStore(sjson)

            # Secret roundtrip (on Windows DPAPI always works; on headless macOS CI Keychain may be locked)
            use_mock_vault = False
            if platform_util.IS_WINDOWS:
                enc = secret_store.encrypt_secret("secret-pass-123", "unit-test")
                self.assertTrue(enc.startswith("dpapi:"))
                self.assertEqual(secret_store.decrypt_secret(enc), "secret-pass-123")
            elif platform_util.IS_MACOS:
                try:
                    enc = secret_store.encrypt_secret("secret-pass-123", "unit-test")
                    self.assertTrue(enc.startswith("keychain:"))
                    self.assertEqual(secret_store.decrypt_secret(enc), "secret-pass-123")
                except RuntimeError:
                    use_mock_vault = True

            orig_enc, orig_dec = secret_store.encrypt_secret, secret_store.decrypt_secret
            if use_mock_vault:
                mem_vault: dict[str, str] = {}
                secret_store.encrypt_secret = lambda s, key_hint="default": (mem_vault.__setitem__(key_hint, s) or f"mock:{key_hint}")
                secret_store.decrypt_secret = lambda p: mem_vault[p.split(":", 1)[1]]

            try:
                rec1 = store.upsert(
                    slot_id="slot-1",
                    name="Primary Account",
                    mode="bridge",
                    local_port=18101,
                    expected_exit_ip="8.8.4.4",
                    upstream_raw="1.2.3.4:12345:alice:pass123",
                )
                self.assertEqual(rec1["id"], "slot-1")
                dec = store.decrypt_upstream(rec1)
                self.assertEqual(dec["username"], "alice")
                self.assertEqual(dec["password"], "pass123")

                # Collision rejections: same port, same exit IP, forbidden port, mutating exit IP
                with self.assertRaises(ValueError):
                    store.upsert(slot_id="slot-2", name="S2", mode="external", local_port=18101, expected_exit_ip="9.9.9.9")
                with self.assertRaises(ValueError):
                    store.upsert(slot_id="slot-2", name="S2", mode="external", local_port=18102, expected_exit_ip="8.8.4.4")
                with self.assertRaises(ValueError):
                    store.upsert(slot_id="slot-2", name="S2", mode="external", local_port=config.PANEL_PORT, expected_exit_ip="9.9.9.9")
                with self.assertRaises(ValueError):
                    store.upsert(slot_id="slot-1", name="Primary Account", mode="bridge", local_port=18101, expected_exit_ip="1.1.1.1", keep_existing_secret=True)

                # Default slot pref
                rec2 = store.upsert(slot_id="slot-2", name="Second", mode="external", local_port=18102, expected_exit_ip="9.9.9.9")
                config.save_prefs({"default_slot_id": rec2["id"]}, path=pjson)
                self.assertEqual(store.get_default_slot(prefs_path=pjson)["id"], "slot-2")

                # Remove only removes JSON record
                self.assertTrue(store.remove("slot-2"))
                self.assertIsNone(store.get("slot-2"))
            finally:
                secret_store.encrypt_secret, secret_store.decrypt_secret = orig_enc, orig_dec

            # Vendor proxy shorthand formats: socks5h:// and user:pass@IP:PORT
            p_s5h = config.parse_upstream_proxy("socks5h://alice:pw@1.2.3.4:1080")
            self.assertEqual((p_s5h["scheme"], p_s5h["host"], p_s5h["port"]), ("socks5", "1.2.3.4", 1080))
            p_at = config.parse_upstream_proxy("bob:sec@1.2.3.5:8080")
            self.assertEqual((p_at["scheme"], p_at["host"], p_at["port"], p_at["username"]), ("http", "1.2.3.5", 8080, "bob"))

    def test_hardened_slot_proxy_http_socks5_and_blocking(self):
        self.assertGreaterEqual(SlotProxyServer.request_queue_size, 128)

        # Simple backend HTTP server
        class _Echo(BaseHTTPRequestHandler):
            def log_message(self, *a): return
            def do_GET(self):
                body = b"198.51.100.77"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        backend = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
        bport = backend.server_address[1]
        threading.Thread(target=backend.serve_forever, daemon=True).start()

        mock_http = _MockHttpProxy("u1", "p1")
        threading.Thread(target=mock_http.serve_forever, daemon=True).start()

        mock_s5 = _MockSocks5Proxy("s5u", "s5p")
        threading.Thread(target=mock_s5.serve_forever, daemon=True).start()

        # 1) HTTP upstream proxy + blocking checks
        up_http = config.parse_upstream_proxy(f"http://u1:p1@127.0.0.1:{mock_http.port}")
        br_block = SlotProxyServer(0, up_http, allow_loopback_targets=False, allow_downloads_claude=False)
        threading.Thread(target=br_block.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        try:
            # downloads.claude.ai must be 403 blocked
            c = http.client.HTTPConnection("127.0.0.1", br_block.bound_port, timeout=5)
            c.request("GET", "http://downloads.claude.ai/releases/RELEASES", headers={"Host": "downloads.claude.ai"})
            r = c.getresponse()
            self.assertEqual(r.status, 403)
            self.assertIn("BlockedDomain", r.getheader("X-SBClaude-Blocked") or "")
            c.close()

            # Private IP must be 403 blocked
            c2 = http.client.HTTPConnection("127.0.0.1", br_block.bound_port, timeout=5)
            c2.request("GET", "http://192.168.1.1/", headers={"Host": "192.168.1.1"})
            self.assertEqual(c2.getresponse().status, 403)
            c2.close()
        finally:
            br_block.shutdown_and_sever()

        # 2) SOCKS5 upstream with remote DNS ATYP=3 (localhost domain)
        up_s5 = config.parse_upstream_proxy(f"socks5://s5u:s5p@127.0.0.1:{mock_s5.port}")
        br_s5 = SlotProxyServer(0, up_s5, allow_loopback_targets=True)
        threading.Thread(target=br_s5.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        try:
            c3 = http.client.HTTPConnection("127.0.0.1", br_s5.bound_port, timeout=5)
            c3.request("GET", f"http://localhost:{bport}/ip", headers={"Host": f"localhost:{bport}"})
            resp = c3.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.read().decode().strip(), "198.51.100.77")
            self.assertIn(3, mock_s5.seen_atyp)  # Remote DNS ATYP=3 verified
            c3.close()
        finally:
            br_s5.shutdown_and_sever()
            mock_s5.shutdown()
            mock_s5.server_close()
            mock_http.shutdown()
            mock_http.server_close()
            backend.shutdown()
            backend.server_close()

    def test_mihomo_yaml_dialer_proxy_shorthand_and_syntax(self):
        # 1) Single-line 4-part shorthand auto-converts
        yml_1, names_1 = slot_mihomo.build_mihomo_config_yaml(18111, "1.2.3.4:1080:bob:sec")
        self.assertEqual(names_1, ["Slot-Node"])
        self.assertIn("DOMAIN-SUFFIX,downloads.claude.ai,REJECT", yml_1)
        self.assertIn("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", yml_1)
        self.assertIn("IP-CIDR6,2607:6bc0::/48,REJECT,no-resolve", yml_1)
        self.assertIn("enable: true", yml_1)
        self.assertIn("proxy-server-nameserver:", yml_1)
        self.assertNotIn("listen:", yml_1)

        # 2) Multi-node with dialer-proxy excludes relay hop from SLOT-PROXY
        chain_yaml = """
- {name: Relay-Hop, type: socks5, server: 1.2.3.4, port: 1080, username: r, password: p}
- {name: US-Landing, type: socks5, server: 1.2.3.5, port: 1080, username: u, password: p, dialer-proxy: Relay-Hop}
"""
        yml_2, names_2 = slot_mihomo.build_mihomo_config_yaml(18112, chain_yaml)
        self.assertEqual(names_2, ["US-Landing"])
        self.assertNotIn('- "Relay-Hop"', yml_2)
        self.assertIn('- "US-Landing"', yml_2)

        # 3) Nested braces before name: & trailing proxy-groups:/rules: cleanly handled
        nested_yaml = """proxies:
  - {reality-opts: {public-key: abc123, short-id: 01}, name: "US-Reality-01", type: vless, server: 1.2.3.4, port: 443}
proxy-groups:
  - name: IGNORED
rules:
  - MATCH,IGNORED
"""
        blk_n, names_n = slot_mihomo.normalize_and_extract_proxy_names(nested_yaml)
        self.assertEqual(names_n, ["US-Reality-01"])
        self.assertNotIn("proxy-groups:", blk_n)

        # 4) Forbidden top-level keys rejected
        with self.assertRaises(ValueError):
            slot_mihomo.normalize_and_extract_proxy_names("tun:\n  enable: true\n- {name: X, type: http, server: 1.1.1.1, port: 80}")

        # 4) If real mihomo binary exists on host, run -t syntax verification in temp dir
        src_mh = slot_mihomo.find_source_mihomo()
        if src_mh:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
                cfg_p = os.path.join(tmp, "test.yaml")
                with open(cfg_p, "w", encoding="utf-8") as f:
                    f.write(yml_2)
                ok, out = slot_mihomo.test_mihomo_config_syntax(cfg_p, tmp, mihomo_exe=src_mh)
                self.assertTrue(ok, f"mihomo -t failed: {out}")

    def test_env_cleaner_scan_and_safe_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = os.path.join(tmp, "home")
            fake_local = os.path.join(tmp, "local")
            fake_roam = os.path.join(tmp, "roaming")
            os.makedirs(os.path.join(fake_home, ".claude", "skills"), exist_ok=True)
            os.makedirs(os.path.join(fake_roam, "Claude"), exist_ok=True)
            with open(os.path.join(fake_home, ".claude.json"), "w", encoding="utf-8") as f:
                f.write('{"oauthAccount": "old"}')
            with open(os.path.join(fake_home, ".claude", "history.jsonl"), "w", encoding="utf-8") as f:
                f.write('{"prompt":"old"}\n')

            scan = env_cleaner.scan_legacy_residue(
                home_dir=fake_home,
                local_appdata=fake_local,
                roaming_appdata=fake_roam,
                check_system=False,
            )
            self.assertFalse(scan["clean_files"])
            found_paths = [it["path"] for it in scan["items"]]
            self.assertIn(os.path.join(fake_home, ".claude.json"), found_paths)
            self.assertIn(os.path.join(fake_home, ".claude"), found_paths)
            if platform_util.IS_WINDOWS:
                self.assertIn(os.path.join(fake_roam, "Claude"), found_paths)

            arch = env_cleaner.archive_legacy_residue(found_paths, archive_parent=tmp)
            self.assertTrue(arch["ok"])
            self.assertTrue(os.path.isdir(arch["archive_dir"]))
            self.assertFalse(os.path.exists(os.path.join(fake_home, ".claude.json")))

            # Clean ~/.claude (only skills + settings.json) should NOT trigger residue
            os.makedirs(os.path.join(fake_home, ".claude", "skills"), exist_ok=True)
            with open(os.path.join(fake_home, ".claude", "settings.json"), "w", encoding="utf-8") as f:
                f.write("{}")
            scan2 = env_cleaner.scan_legacy_residue(
                home_dir=fake_home, local_appdata=fake_local, roaming_appdata=fake_roam, check_system=False
            )
            self.assertTrue(scan2["clean_files"])

            # Verify unshielded global claude on PATH is detected while slot bin/ is excluded
            fake_global = os.path.join(tmp, "global-bin")
            os.makedirs(fake_global, exist_ok=True)
            g_name = "claude.cmd" if platform_util.IS_WINDOWS else "claude"
            g_bin = os.path.join(fake_global, g_name)
            with open(g_bin, "w", encoding="utf-8") as f:
                f.write("@echo off\n" if platform_util.IS_WINDOWS else "#!/bin/sh\n")
            if not platform_util.IS_WINDOWS:
                os.chmod(g_bin, 0o755)
            orig_path = os.environ.get("PATH", "")
            os.environ["PATH"] = fake_global + os.pathsep + orig_path
            try:
                hits = env_cleaner._find_unshielded_global_claude_bins(slots_root=os.path.join(tmp, "slots"))
                self.assertTrue(any(os.path.normcase(p) == os.path.normcase(g_bin) for p in hits))
            finally:
                os.environ["PATH"] = orig_path

    def test_os_tz_vs_exit_geo_consistency(self):
        us_geo = {"ok": True, "blocked": False, "country": "US", "timezone": "America/Los_Angeles", "isp": "AT&T"}
        cn_geo = {"ok": False, "blocked": True, "country": "CN", "timezone": "Asia/Shanghai", "summary": "CN"}

        if platform_util.IS_WINDOWS:
            os_match = {"ok": True, "tz": "Pacific Standard Time", "country": "US", "geo_id": "244", "detail": ""}
            os_mismatch = {"ok": True, "tz": "China Standard Time", "country": "CN", "geo_id": "45", "detail": ""}
            r_ok = platform_util.compare_os_tz_with_exit_geo(os_match, us_geo)
            self.assertTrue(r_ok["ok"])
            r_bad = platform_util.compare_os_tz_with_exit_geo(os_mismatch, us_geo)
            self.assertFalse(r_bad["ok"])
            self.assertIn("Pacific Standard Time", r_bad["fix_hint"])
            r_blk = platform_util.compare_os_tz_with_exit_geo(os_match, cn_geo)
            self.assertFalse(r_blk["ok"])
        else:
            os_match = {"ok": True, "tz": "America/Los_Angeles", "country": "US", "geo_id": "en_US", "detail": ""}
            os_mismatch = {"ok": True, "tz": "Asia/Shanghai", "country": "CN", "geo_id": "zh_CN", "detail": ""}
            self.assertTrue(platform_util.compare_os_tz_with_exit_geo(os_match, us_geo)["ok"])
            r_bad = platform_util.compare_os_tz_with_exit_geo(os_mismatch, us_geo)
            self.assertFalse(r_bad["ok"])
            self.assertIn("America/Los_Angeles", r_bad["fix_hint"])
            self.assertFalse(platform_util.compare_os_tz_with_exit_geo(os_match, cn_geo)["ok"])

        # Verify strict timezone resolver blocks injection payloads
        if platform_util.IS_WINDOWS:
            self.assertEqual(platform_util.resolve_target_os_tz("America/Los_Angeles"), "Pacific Standard Time")
            with self.assertRaises(ValueError):
                platform_util.resolve_target_os_tz("Pacific & calc")
        else:
            self.assertEqual(platform_util.resolve_target_os_tz("America/Los_Angeles"), "America/Los_Angeles")
            with self.assertRaises(ValueError):
                platform_util.resolve_target_os_tz("America/New_York; id")

    def test_slot_guard_fw_validation_dual_probe_settings_cli_reset(self):
        # 1) Full-attribute firewall field validation (Windows full-range IPv6 ::-ffff:..., ::/0 compat, Direction + Profile)
        full_ipv6 = "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
        self.assertTrue(slot_guard.validate_fw_rule_fields("PublicIPv4", "Any", "Any", "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255", 18101))
        self.assertTrue(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", full_ipv6, 18101))
        self.assertTrue(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", "0:0:0:0:0:0:0:0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 18101))
        self.assertTrue(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", "0000:0000:0000:0000:0000:0000:0000:0000-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 18101))
        self.assertTrue(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", "::/0", 18101))
        self.assertFalse(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 18101))
        self.assertFalse(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", full_ipv6, 18101, direction="Inbound"))
        self.assertFalse(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", full_ipv6, 18101, profile="Public"))
        self.assertFalse(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", "::/0", 18101, direction="Inbound"))
        self.assertFalse(slot_guard.validate_fw_rule_fields("AllIPv6", "Any", "Any", "::/0", 18101, profile="Public"))
        self.assertTrue(slot_guard.validate_fw_rule_fields("LoopbackUDP", "UDP", "Any", "127.0.0.0/255.0.0.0", 18101))
        self.assertTrue(slot_guard.validate_fw_rule_fields("LoopbackOtherPorts", "TCP", "1-18100,18102-65535", "127.0.0.0/255.0.0.0", 18101))
        self.assertFalse(slot_guard.validate_fw_rule_fields("LoopbackOtherPorts", "TCP", "1-18101,18103-65535", "127.0.0.0/255.0.0.0", 18101))
        # Ensure Windows Apply-Firewall-Lock.ps1 never uses '::/0' (rejected by Win11 fwbase.dll FwVerifyAddresses 0x00100046)
        ps1_path = os.path.join(REPO_ROOT, "scripts", "windows", "Apply-Firewall-Lock.ps1")
        with open(ps1_path, "r", encoding="utf-8-sig") as f:
            ps1_text = f.read()
        self.assertIn(full_ipv6, ps1_text)
        self.assertNotIn("::/0", ps1_text)

        # 2) Dual-probe fallback when primary probe fails
        class _ProbeSrv(BaseHTTPRequestHandler):
            def log_message(self, *a): return
            def do_GET(self):
                if self.path == "/fail":
                    self.send_response(503)
                    self.end_headers()
                    return
                body = b"8.8.8.8"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        psrv = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeSrv)
        pport = psrv.server_address[1]
        threading.Thread(target=psrv.serve_forever, daemon=True).start()
        mh = _MockHttpProxy()
        threading.Thread(target=mh.serve_forever, daemon=True).start()
        try:
            res = slot_guard.probe_exit_ip_via_local_port(
                mh.port,
                probe_urls=(f"http://127.0.0.1:{pport}/fail", f"http://127.0.0.1:{pport}/fail"),
                fallback_ipv4_url=f"http://127.0.0.1:{pport}/fallback",
                fallback_dual_url=f"http://127.0.0.1:{pport}/fallback2",
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["fallback"])
            self.assertEqual(res["ip"], "8.8.8.8")
        finally:
            mh.shutdown()
            mh.server_close()
            psrv.shutdown()
            psrv.server_close()

        # 3) Provisioning, settings self-heal, read-only claude-code blocker, CLI sync, archive_reset
        with tempfile.TemporaryDirectory() as tmp:
            slots_dir = os.path.join(tmp, "slots")
            cli_tpl = os.path.join(tmp, "cli-tpl")
            os.makedirs(cli_tpl, exist_ok=True)
            cli_name = "claude-cli-core.exe" if platform_util.IS_WINDOWS else "claude-cli-core"
            with open(os.path.join(cli_tpl, cli_name), "wb") as f:
                f.write(b"MZ-fake-cli")

            slot = {"id": "slot-1", "name": "T1", "mode": "external", "local_port": 18105, "expected_exit_ip": "8.8.8.8", "tz": "America/New_York"}
            slot_guard.provision_slot_files(slot, slots_dir=slots_dir)
            paths = config.slot_paths("slot-1", slots_dir)
            self.assertTrue(os.path.isfile(os.path.join(paths["user_data_dir"], "claude-code")))

            with open(paths["settings_path"], "r", encoding="utf-8") as f:
                st = json.load(f)
            self.assertEqual(st["env"]["DISABLE_TELEMETRY"], "1")
            self.assertIn("Bash(*NetFirewallRule*)", st["permissions"]["deny"])

            cli_res = slot_guard.provision_slot_cli(slot, slots_dir=slots_dir, cli_source_dir=cli_tpl)
            self.assertTrue(os.path.isfile(cli_res["cli_exe_path"]))
            self.assertTrue(os.path.isfile(cli_res["launch_cli_script"]))
            shim_file = os.path.join(paths["bin_dir"], "claude.cmd" if platform_util.IS_WINDOWS else "claude")
            self.assertTrue(os.path.isfile(shim_file))
            proc_env = slot_watchdog.build_slot_process_env(slot, slots_dir=slots_dir)
            self.assertTrue(proc_env["PATH"].startswith(paths["bin_dir"] + os.pathsep))
            self.assertEqual(proc_env["npm_config_https_proxy"], "http://127.0.0.1:18105")
            self.assertEqual(proc_env["GLOBAL_AGENT_HTTPS_PROXY"], "http://127.0.0.1:18105")
            win_cmd = slot_watchdog.build_windows_cli_cmd(slot, cli_res["cli_exe_path"])
            self.assertNotIn(">", win_cmd)
            self.assertNotIn("<", win_cmd)

            # Seed & verify lightweight isolated login browser prefs + hardened launch args + reset archival
            pref_file = slot_watchdog.seed_isolated_browser_prefs(slot, slots_dir=slots_dir)
            with open(pref_file, "r", encoding="utf-8") as f:
                bprefs = json.load(f)
            self.assertEqual(bprefs["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp")
            self.assertFalse(bprefs["dns_prefetching"]["enabled"])
            self.assertEqual(bprefs["profile"]["default_content_setting_values"]["geolocation"], 2)
            bargs = slot_watchdog.build_isolated_browser_args(slot, "chrome", "https://claude.ai", slots_dir=slots_dir)
            self.assertIn("--host-resolver-rules=MAP localhost 127.0.0.1 , MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", bargs)
            self.assertIn("--proxy-server=http://127.0.0.1:18105", bargs)
            self.assertIn("--disable-quic", bargs)
            self.assertIn("--disable-extensions", bargs)
            self.assertIn("--disable-sync", bargs)
            self.assertIn("--disable-features=AsyncDns,DnsOverHttps,MediaRouter,DialMediaRouteProvider,WebRtcHideLocalIpsWithMdns", bargs)
            self.assertIn("--disable-component-extensions-with-background-pages", bargs)
            with self.assertRaises(ValueError):
                slot_watchdog.build_isolated_browser_args(slot, "chrome", "file:///etc/passwd", slots_dir=slots_dir)

            # Simulate logged-in state & verify archive_reset_slot moves profile credentials AND browser-data while keeping settings.json
            with open(os.path.join(paths["profile_dir"], ".claude.json"), "w", encoding="utf-8") as f:
                f.write('{"logged":true}')
            with open(os.path.join(paths["profile_dir"], ".credentials.json"), "w", encoding="utf-8") as f:
                f.write('{"tok":"x"}')
            self.assertTrue(slot_guard.detect_slot_logged_in("slot-1", slots_dir)["logged_in"])
            ar = slot_guard.archive_reset_slot("slot-1", slots_dir)
            self.assertFalse(os.path.exists(os.path.join(paths["profile_dir"], ".claude.json")))
            self.assertFalse(os.path.exists(os.path.join(paths["profile_dir"], ".credentials.json")))
            self.assertFalse(os.path.exists(paths["browser_data_dir"]))
            self.assertTrue(os.path.isdir(os.path.join(ar["archived_to"], "browser-data")))
            self.assertTrue(os.path.isfile(paths["settings_path"]))
            self.assertTrue(os.path.isfile(os.path.join(ar["archived_to"], "profile", ".claude.json")))

            # 4) Strict mode vs Standard mode in run_six_dim_gate (TZ mismatch + legacy residue)
            os.makedirs(os.path.dirname(paths["exe_path"]), exist_ok=True)
            with open(paths["exe_path"], "wb") as f:
                f.write(b"MZ-fake-desktop")
            dirty_res = {"ok": False, "clean_files": False, "items": [{"path": "x"}], "msix_packages": [], "unprotected_shortcuts": [], "summary": "发现 1 处旧残留"}
            cn_tz = {"ok": True, "tz": "China Standard Time", "country": "CN", "geo_id": "45", "detail": "CN"}
            us_geo_cache = os.path.join(tmp, "geo.json")
            with open(us_geo_cache, "w", encoding="utf-8") as f:
                json.dump({"8.8.8.8": {"ok": True, "blocked": False, "country": "US", "timezone": "America/Los_Angeles", "isp": "ISP", "ts": 9999999999}}, f)
            orig_geo_file = config.GEO_CACHE_FILE
            config.GEO_CACHE_FILE = us_geo_cache
            try:
                psrv2 = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeSrv)
                pport2 = psrv2.server_address[1]
                threading.Thread(target=psrv2.serve_forever, daemon=True).start()
                mh2 = _MockHttpProxy()
                threading.Thread(target=mh2.serve_forever, daemon=True).start()
                slot_m = dict(slot, local_port=mh2.port)
                try:
                    g_std = slot_guard.run_six_dim_gate(
                        slot_m, [slot_m], slots_dir=slots_dir, require_firewall=False, strict_mode=False,
                        probe_urls=(f"http://127.0.0.1:{pport2}/ok", f"http://127.0.0.1:{pport2}/ok"),
                        os_tz_override=cn_tz, residue_override=dirty_res,
                    )
                    self.assertTrue(g_std["ok"])
                    self.assertTrue(g_std["dims"][1]["warn"])
                    self.assertTrue(g_std["dims"][5]["warn"])

                    g_strict = slot_guard.run_six_dim_gate(
                        slot_m, [slot_m], slots_dir=slots_dir, require_firewall=False, strict_mode=True,
                        probe_urls=(f"http://127.0.0.1:{pport2}/ok", f"http://127.0.0.1:{pport2}/ok"),
                        os_tz_override=cn_tz, residue_override=dirty_res,
                    )
                    self.assertFalse(g_strict["ok"])
                    if platform_util.IS_WINDOWS:
                        self.assertFalse(g_strict["dims"][1]["ok"])
                    self.assertFalse(g_strict["dims"][5]["ok"])
                finally:
                    mh2.shutdown()
                    mh2.server_close()
                    psrv2.shutdown()
                    psrv2.server_close()
            finally:
                config.GEO_CACHE_FILE = orig_geo_file

    def test_template_downloaders_desktop_and_cli(self):
        # Build mock .nupkg zip
        nupkg_buf = io.BytesIO()
        with zipfile.ZipFile(nupkg_buf, "w") as zf:
            zf.writestr("lib/net45/claude.exe", b"MZ-official-desktop")
            zf.writestr("lib/net45/Squirrel.exe", b"skip-me")
            zf.writestr("lib/net45/resources/app.asar", b"asar-data")
        nupkg_bytes = nupkg_buf.getvalue()
        nupkg_sha1 = hashlib.sha1(nupkg_bytes).hexdigest().upper()
        releases_txt = f"{nupkg_sha1} AnthropicClaude-1.9.0-full.nupkg {len(nupkg_bytes)}\n".encode()

        cli_bytes = b"MZ-official-cli-binary"
        cli_sha256 = hashlib.sha256(cli_bytes).hexdigest().upper()
        plat_key = "win32-x64" if platform_util.IS_WINDOWS else ("darwin-arm64" if platform_util.IS_ARM64 else "darwin-x64")
        remote_bin = "claude.exe" if platform_util.IS_WINDOWS else "claude"
        manifest_bytes = json.dumps({"platforms": {plat_key: {"checksum": cli_sha256, "size": len(cli_bytes)}}}).encode()

        class _DistSrv(BaseHTTPRequestHandler):
            def log_message(self, *a): return
            def do_GET(self):
                if self.path == "/win/RELEASES-REDIRECT":
                    self.send_response(302)
                    self.send_header("Location", "/win/RELEASES")
                    self.end_headers()
                    return
                routes = {
                    "/ip": b"8.8.4.4",
                    "/win/RELEASES": releases_txt,
                    "/win/AnthropicClaude-1.9.0-full.nupkg": nupkg_bytes,
                    "/cli/latest": b"2.1.12",
                    "/cli/2.1.12/manifest.json": manifest_bytes,
                    f"/cli/2.1.12/{plat_key}/{remote_bin}": cli_bytes,
                }
                if self.path in routes:
                    body = routes[self.path]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.end_headers()

        dist = ThreadingHTTPServer(("127.0.0.1", 0), _DistSrv)
        dport = dist.server_address[1]
        threading.Thread(target=dist.serve_forever, daemon=True).start()
        mh = _MockHttpProxy()
        threading.Thread(target=mh.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory() as tmp:
            tpl_dir = os.path.join(tmp, "desktop-template")
            cli_dir = os.path.join(tmp, "cli-template")
            try:
                # 1) Desktop download + Squirrel skip + version check
                res = template_downloader.download_official_template(
                    mode="external",
                    external_port=mh.port,
                    template_dir=tpl_dir,
                    base_url=f"http://127.0.0.1:{dport}/win/",
                    probe_urls=(f"http://127.0.0.1:{dport}/ip", f"http://127.0.0.1:{dport}/ip"),
                    signature_verifier=lambda _p: (True, "Valid|CN=Anthropic"),
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["version"], "1.9.0")
                self.assertTrue(os.path.isfile(os.path.join(tpl_dir, "claude-core.exe")))
                self.assertFalse(os.path.exists(os.path.join(tpl_dir, "Squirrel.exe")))

                chk = template_downloader.check_latest_template_version(
                    mode="external",
                    external_port=mh.port,
                    template_dir=tpl_dir,
                    base_url=f"http://127.0.0.1:{dport}/win/",
                    probe_urls=(f"http://127.0.0.1:{dport}/ip", f"http://127.0.0.1:{dport}/ip"),
                )
                self.assertEqual(chk["latest_version"], "1.9.0")
                if platform_util.IS_WINDOWS:
                    self.assertFalse(chk["update_available"])

                # 2) Zip-slip protection check
                bad_zip = os.path.join(tmp, "evil.nupkg")
                with zipfile.ZipFile(bad_zip, "w") as zf:
                    zf.writestr("lib/net45/../../escape.exe", b"evil")
                with self.assertRaises(RuntimeError):
                    template_downloader._safe_extract_nupkg(bad_zip, os.path.join(tmp, "out"))

                # 3) Paid CLI download + SHA-256 verification + 302 redirect via proxy check
                redir_data, _, _ = template_downloader._http_get_via_local_proxy(mh.port, f"http://127.0.0.1:{dport}/win/RELEASES-REDIRECT")
                self.assertEqual(redir_data, releases_txt)
                cli_res = template_downloader.download_official_cli_template(
                    mode="external",
                    external_port=mh.port,
                    cli_dir=cli_dir,
                    bucket_url_override=f"http://127.0.0.1:{dport}/cli",
                    probe_urls=(f"http://127.0.0.1:{dport}/ip", f"http://127.0.0.1:{dport}/ip"),
                    signature_verifier=lambda _p: (True, "Valid|CN=Anthropic"),
                )
                self.assertTrue(cli_res["ok"])
                self.assertEqual(cli_res["version"], "2.1.12")
                self.assertTrue(template_downloader.get_cli_template_info(cli_dir)["ready"])
            finally:
                mh.shutdown()
                mh.server_close()
                dist.shutdown()
                dist.server_close()

    def test_audit_classify_and_anthropic_probe(self):
        self.assertTrue(slot_audit.classify_tcp_connection("127.0.0.1", 18101, "Established", 18101)[0])
        self.assertTrue(slot_audit.classify_tcp_connection("0.0.0.0", 0, "Bound", 18101)[0])
        self.assertFalse(slot_audit.classify_tcp_connection("127.0.0.1", 17890, "Established", 18101)[0])
        self.assertFalse(slot_audit.classify_tcp_connection("160.79.104.10", 443, "Established", 18101)[0])

        class _CfSrv(BaseHTTPRequestHandler):
            def log_message(self, *a): return
            def do_GET(self):
                if self.path == "/clean":
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error":"auth_required"}')
                else:
                    self.send_response(403)
                    self.send_header("cf-mitigated", "challenge")
                    self.end_headers()
                    self.wfile.write(b"<title>Just a moment...</title>")

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _CfSrv)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        mh = _MockHttpProxy()
        threading.Thread(target=mh.serve_forever, daemon=True).start()
        try:
            ok1, _ = slot_audit.probe_anthropic_endpoints_via_local_port(mh.port, endpoints=(f"http://127.0.0.1:{port}/clean",))
            ok2, msg2 = slot_audit.probe_anthropic_endpoints_via_local_port(mh.port, endpoints=(f"http://127.0.0.1:{port}/cf",))
            self.assertTrue(ok1)
            self.assertFalse(ok2)
            self.assertIn("CF", msg2)
        finally:
            mh.shutdown()
            mh.server_close()
            srv.shutdown()
            srv.server_close()

    def test_panel_server_endpoints_and_csrf(self):
        with tempfile.TemporaryDirectory() as tmp:
            sjson = os.path.join(tmp, "slots.json")
            sdir = os.path.join(tmp, "slots")
            state = panel_server.PanelState(sjson, sdir, 0)
            srv = ThreadingHTTPServer(("127.0.0.1", 0), panel_server.make_handler(state))
            port = srv.server_address[1]
            state.port = port
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                c.request("GET", "/")
                r = c.getresponse()
                self.assertEqual(r.status, 200)
                self.assertEqual((r.getheader("Cache-Control") or "").lower(), "no-store")
                idx_body = r.read().decode("utf-8")
                self.assertIn("SBClaude", idx_body)
                m_tok = re.search(r'<meta\s+name="sbclaude-token"\s+content="([a-f0-9]+)"', idx_body)
                self.assertIsNotNone(m_tok)
                api_tok = m_tok.group(1)
                self.assertEqual(api_tok, state.api_token)
                auth_hdr = {"Content-Type": "application/json", "X-SBClaude-Token": api_tok}

                c.request("GET", "/favicon.ico")
                r_ico = c.getresponse()
                self.assertEqual(r_ico.status, 200)
                self.assertEqual(r_ico.read(4), b"\x00\x00\x01\x00")

                c.request("GET", "/api/health")
                h = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(h["ok"])
                self.assertEqual(h["app"], "SBClaude")
                self.assertEqual(h["version"], "2.7.3")

                c.request("GET", "/api/overview")
                ov = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(ov["ok"])
                self.assertEqual(ov["version"], "2.7.3")
                self.assertIsInstance(ov["shortcuts_ready"], bool)
                self.assertTrue(ov["disable_cowork"])
                self.assertIsInstance(ov["host_tun_detected"], bool)

                # v2.6 animated scene.svg & monochrome pixel Clawd SVG assets serve cleanly offline
                c.request("GET", "/assets/scene.svg")
                r_sc = c.getresponse()
                self.assertEqual(r_sc.status, 200)
                self.assertIn("image/svg+xml", r_sc.getheader("Content-Type", ""))
                self.assertIn("<svg", r_sc.read(256).decode("utf-8", errors="ignore"))
                c.request("GET", "/assets/claudeguard.svg")
                r_px = c.getresponse()
                self.assertEqual(r_px.status, 200)
                self.assertIn("crispEdges", r_px.read().decode("utf-8"))

                c.request("GET", "/api/env/scan")
                es = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(es["ok"])
                self.assertIn("residue", es)

                # CSRF Origin + Host DNS-rebinding + X-SBClaude-Token + Content-Type checks MUST block unauthorized POSTs
                c.request("POST", "/api/slot/save", body="{}", headers={"Content-Type": "application/json", "Origin": "https://evil.example", "X-SBClaude-Token": api_tok})
                r_csrf = c.getresponse()
                r_csrf.read()
                self.assertEqual(r_csrf.status, 403)

                c.request("POST", "/api/slot/save", body="{}", headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port + 1}", "X-SBClaude-Token": api_tok})
                r_xport = c.getresponse()
                r_xport.read()
                self.assertEqual(r_xport.status, 403)

                # Missing or wrong local token MUST return 403
                c.request("POST", "/api/slot/save", body="{}", headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
                r_notok = c.getresponse()
                r_notok.read()
                self.assertEqual(r_notok.status, 403)

                # Non-JSON Content-Type MUST return 415
                c.request("POST", "/api/slot/save", body="{}", headers={"Content-Type": "text/plain", "X-SBClaude-Token": api_tok})
                r_ct = c.getresponse()
                r_ct.read()
                self.assertEqual(r_ct.status, 415)

                c.request("GET", "/api/health", headers={"Host": "evil.example"})
                r_rebind = c.getresponse()
                r_rebind.read()
                self.assertEqual(r_rebind.status, 403)

                c.request("POST", "/api/slot/save", body="{}", headers={"Host": "evil.example", "Content-Type": "application/json", "X-SBClaude-Token": api_tok})
                r_rebind_post = c.getresponse()
                r_rebind_post.read()
                self.assertEqual(r_rebind_post.status, 403)

                # Save a slot and verify Fail-Closed rejects start without desktop/firewall
                payload = json.dumps({
                    "id": "slot-1", "name": "Test Slot", "mode": "external",
                    "local_port": 18199, "expected_exit_ip": "1.1.1.1",
                })
                c.request("POST", "/api/slot/save", body=payload, headers={**auth_hdr, "Origin": f"http://127.0.0.1:{port}"})
                r_save = c.getresponse()
                self.assertEqual(r_save.status, 200)
                r_save.read()

                c.request("POST", "/api/slot/start", body=json.dumps({"slot_id": "slot-1"}), headers=auth_hdr)
                r_start = c.getresponse()
                r_start.read()
                self.assertEqual(r_start.status, 400)

                # Strict mode toggle persists to scoped prefs_json and appears in /api/overview
                c.request("POST", "/api/strict_mode/toggle", body=json.dumps({"enabled": True}), headers=auth_hdr)
                r_st = c.getresponse()
                self.assertEqual(r_st.status, 200)
                self.assertTrue(json.loads(r_st.read().decode("utf-8"))["strict_mode"])

                c.request("GET", "/api/overview")
                ov2 = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(ov2["strict_mode"])
                self.assertIn("upgrade_state", ov2)

                # Diagnostic report MUST redact public exit IPs while keeping 127.0.0.1
                slot_guard.append_slot_log("slot-1", "test exit ip 1.1.1.1 via 127.0.0.1:18199", "INFO", sdir)
                c.request("GET", "/api/diagnostic/export?slot_id=slot-1")
                diag = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(diag["ok"])
                self.assertIn("[REDACTED_IP]", diag["markdown"])
                self.assertNotIn("1.1.1.1", diag["markdown"])
                self.assertIn("127.0.0.1:18199", diag["markdown"])

                # TZ sync rejects empty/malicious payloads cleanly; restore fails cleanly when unbacked
                c.request("POST", "/api/env/sync_tz", body=json.dumps({"target_tz": "bad;cmd"}), headers=auth_hdr)
                r_tz = c.getresponse()
                r_tz.read()
                self.assertEqual(r_tz.status, 400)
                c.request("POST", "/api/env/restore_tz", body="{}", headers=auth_hdr)
                r_rtz = c.getresponse()
                r_rtz.read()
                self.assertEqual(r_rtz.status, 400)

                # v2.0 static UI assets must serve cleanly with zero external CDN links
                for asset_path in ("/ui/app.css", "/ui/app.js"):
                    c.request("GET", asset_path)
                    ra = c.getresponse()
                    self.assertEqual(ra.status, 200)
                    body_txt = ra.read().decode("utf-8")
                    self.assertGreater(len(body_txt), 500)
                    self.assertNotIn("fonts.googleapis.com", body_txt)
                    self.assertNotIn("cdn.jsdelivr.net", body_txt)

                # v2.0 Clash Verge reference template viewer & path traversal block
                c.request("GET", "/api/routes/clash_template?file=Script.js")
                rtpl = c.getresponse()
                self.assertEqual(rtpl.status, 200)
                self.assertIn("function main", json.loads(rtpl.read().decode("utf-8"))["content"])
                c.request("GET", "/api/routes/clash_template?file=../README.md")
                rbad = c.getresponse()
                rbad.read()
                self.assertEqual(rbad.status, 400)

                # v2.0 Standby IP pool -> bind to new slot without re-entering credentials
                c.request("POST", "/api/routes/save", body=json.dumps({
                    "label": "US-Standby-01",
                    "mode": "bridge",
                    "expected_exit_ip": "8.8.4.4",
                    "upstream_raw": "1.2.3.4:10800:poolu:poolp",
                    "expire_at": "2027-06-29",
                }), headers=auth_hdr)
                rp = c.getresponse()
                self.assertEqual(rp.status, 200)
                pool_item = json.loads(rp.read().decode("utf-8"))["item"]
                self.assertNotIn("upstream_enc", pool_item)

                c.request("POST", "/api/slot/save", body=json.dumps({
                    "id": "slot-pool", "name": "Pool Bound", "local_port": 18201,
                    "expected_exit_ip": "8.8.4.4", "pool_id": pool_item["id"],
                    "account_email": "demo@example.com",
                }), headers=auth_hdr)
                rs2 = c.getresponse()
                self.assertEqual(rs2.status, 200)
                rs2_data = json.loads(rs2.read().decode("utf-8"))
                self.assertEqual(rs2_data["slot"]["expire_at"], "2027-06-29")
                self.assertEqual(rs2_data["slot"]["account_email"], "demo@example.com")

                # Standby item was consumed on bind
                c.request("GET", "/api/routes/overview")
                rov = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertEqual(len(rov["standby"]), 0)
                self.assertEqual(len(rov["bound"]), 2)

                # v2.0 Subscription YAML import + chained slot creation
                c.request("POST", "/api/subs/add", body=json.dumps({
                    "name": "Demo Relay Sub",
                    "raw_yaml": "proxies:\n  - {name: SG-Relay-01, type: trojan, server: 1.2.3.4, port: 443, password: relaypass}\n",
                }), headers=auth_hdr)
                rsub = c.getresponse()
                self.assertEqual(rsub.status, 200)
                sub_obj = json.loads(rsub.read().decode("utf-8"))["subscription"]
                self.assertEqual(sub_obj["node_count"], 1)

                c.request("POST", "/api/slot/save", body=json.dumps({
                    "id": "slot-chain", "name": "Chain Slot", "local_port": 18202,
                    "expected_exit_ip": "9.9.9.9", "sub_id": sub_obj["id"],
                    "relay_name": "SG-Relay-01", "residential_raw": "1.2.3.5:10800:ru:rp",
                }), headers=auth_hdr)
                rchain = c.getresponse()
                self.assertEqual(rchain.status, 200)
                self.assertEqual(json.loads(rchain.read().decode("utf-8"))["slot"]["route_style"], "chain_relay")

                # v2.6 Airport Direct Subscription Node (no residential IP):
                # 1) Refuse without confirmation, 2) Refuse without server-side probe, 3) Refuse mismatched IP, 4) Allow once server-side probe matches, 5) Allow editing metadata without re-confirming & clearing email
                c.request("POST", "/api/slot/save", body=json.dumps({
                    "id": "slot-direct", "name": "Direct Sub Slot", "local_port": 18203,
                    "route_style": "sub_direct", "expected_exit_ip": "1.2.3.4",
                    "sub_id": sub_obj["id"], "relay_name": "SG-Relay-01",
                }), headers=auth_hdr)
                rdir_deny = c.getresponse()
                rdir_deny.read()
                self.assertEqual(rdir_deny.status, 400)

                c.request("POST", "/api/slot/save", body=json.dumps({
                    "id": "slot-direct", "name": "Direct Sub Slot", "local_port": 18203,
                    "route_style": "sub_direct", "expected_exit_ip": "1.2.3.4",
                    "sub_id": sub_obj["id"], "relay_name": "SG-Relay-01",
                    "sub_direct_confirmed": True,
                }), headers=auth_hdr)
                rdir_noprobe = c.getresponse()
                rdir_noprobe.read()
                self.assertEqual(rdir_noprobe.status, 400)

                state.record_sub_direct_probe(sub_obj["id"], "SG-Relay-01", "1.2.3.4", True)
                c.request("POST", "/api/slot/save", body=json.dumps({
                    "id": "slot-direct", "name": "Direct Sub Slot", "local_port": 18203,
                    "route_style": "sub_direct", "expected_exit_ip": "8.8.8.8",
                    "sub_id": sub_obj["id"], "relay_name": "SG-Relay-01",
                    "sub_direct_confirmed": True,
                }), headers=auth_hdr)
                rdir_spoof = c.getresponse()
                rdir_spoof.read()
                self.assertEqual(rdir_spoof.status, 400)

                c.request("POST", "/api/slot/save", body=json.dumps({
                    "id": "slot-direct", "name": "Direct Sub Slot", "local_port": 18203,
                    "route_style": "sub_direct", "expected_exit_ip": "1.2.3.4",
                    "sub_id": sub_obj["id"], "relay_name": "SG-Relay-01",
                    "sub_direct_confirmed": True, "account_email": "direct@example.com",
                }), headers=auth_hdr)
                rdir_ok = c.getresponse()
                self.assertEqual(rdir_ok.status, 200)
                rdir_slot = json.loads(rdir_ok.read().decode("utf-8"))["slot"]
                self.assertEqual(rdir_slot["route_style"], "sub_direct")
                self.assertEqual(rdir_slot["expected_exit_ip"], "1.2.3.4")
                self.assertEqual(rdir_slot["account_email"], "direct@example.com")

                # Editing existing sub_direct slot metadata (keeping existing secret + clearing email to "") MUST succeed
                c.request("POST", "/api/slot/save", body=json.dumps({
                    "id": "slot-direct", "name": "Direct Renamed", "local_port": 18203,
                    "route_style": "sub_direct", "expected_exit_ip": "1.2.3.4",
                    "keep_existing_secret": True, "account_email": "",
                }), headers=auth_hdr)
                rdir_edit = c.getresponse()
                self.assertEqual(rdir_edit.status, 200)
                rdir_ed_slot = json.loads(rdir_edit.read().decode("utf-8"))["slot"]
                self.assertEqual(rdir_ed_slot["name"], "Direct Renamed")
                self.assertEqual(rdir_ed_slot["account_email"], "")

                # v2.0 route_hits, disk overview, quota refresh, and open_folder traversal guard
                c.request("GET", "/api/slot/route_hits?slot_id=slot-1")
                self.assertEqual(c.getresponse().status, 200)
                c.request("GET", "/api/disk/overview")
                dk = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(dk["ok"])
                c.request("POST", "/api/slot/refresh_quota", body=json.dumps({"slot_id": "slot-1"}), headers=auth_hdr)
                self.assertEqual(c.getresponse().status, 200)

                # v2.1 diagnose & 1-click auto_fix endpoints
                c.request("GET", "/api/slot/diagnose?slot_id=slot-1")
                dg = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(dg["ok"])
                self.assertEqual(len(dg["checks"]), 6)

                slot_guard.set_lock_state("slot-1", True, "test lock", slots_dir=sdir)
                c.request("POST", "/api/slot/auto_fix", body=json.dumps({
                    "slot_id": "slot-1", "fix_firewall": False, "fix_tz": False, "flush_dns": False,
                }), headers=auth_hdr)
                af = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(af["ok"])
                self.assertFalse(slot_guard.get_lock_state("slot-1", sdir)["locked"])
                self.assertGreaterEqual(len(af["fixed"]), 2)

                # Fail-Closed: auto_fix MUST NOT blindly unlock a real IP drift/leak emergency lock, and /api/slot/check unlock=True MUST keep lock on gate failure
                slot_guard.set_lock_state("slot-1", True, "出口 IP 漂移泄露紧急拉闸", slots_dir=sdir)
                c.request("POST", "/api/slot/auto_fix", body=json.dumps({
                    "slot_id": "slot-1", "fix_firewall": False, "fix_tz": False, "flush_dns": False,
                }), headers=auth_hdr)
                af_leak = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(af_leak["ok"])
                self.assertTrue(slot_guard.get_lock_state("slot-1", sdir)["locked"])

                c.request("POST", "/api/slot/check", body=json.dumps({"slot_id": "slot-1", "unlock": True}), headers=auth_hdr)
                rchk_lk = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertFalse(rchk_lk["gate"]["ok"])
                self.assertTrue(slot_guard.get_lock_state("slot-1", sdir)["locked"])
                slot_guard.set_lock_state("slot-1", False, "reset for subsequent tests", slots_dir=sdir)

                c.request("POST", "/api/slot/open_folder", body=json.dumps({"archive_path": os.path.abspath(os.sep)}), headers=auth_hdr)
                rtrav = c.getresponse()
                rtrav.read()
                self.assertEqual(rtrav.status, 400)

                # v2.3 fingerprint profile GET / update / one-click wipe & reset endpoints
                c.request("GET", "/api/slot/fingerprint?slot_id=slot-1")
                rfp = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(rfp["ok"])
                self.assertEqual(rfp["check_url"], "https://ip.net.coffee")
                self.assertEqual(rfp["fingerprint"]["os_kind"], slot_browser_fp.current_host_os_kind())
                orig_seed = rfp["fingerprint"]["seed"]

                c.request("POST", "/api/slot/fingerprint/update", body=json.dumps({"slot_id": "slot-1", "browser_pref": "edge"}), headers=auth_hdr)
                rfpu = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(rfpu["ok"])
                self.assertEqual(rfpu["fingerprint"]["browser_pref"], "edge")
                self.assertEqual(rfpu["fingerprint"]["seed"], orig_seed)

                # Drop fake cookie/cache file inside slot-1/browser-data and verify /reset wipes it + rolls new seed
                bdir_1 = config.slot_paths("slot-1", sdir)["browser_data_dir"]
                os.makedirs(os.path.join(bdir_1, "Default"), exist_ok=True)
                dirty_cookie = os.path.join(bdir_1, "Default", "Cookies")
                with open(dirty_cookie, "wb") as df:
                    df.write(b"failed-signup-cookie-data")
                c.request("POST", "/api/slot/fingerprint/reset", body=json.dumps({"slot_id": "slot-1", "relaunch": False}), headers=auth_hdr)
                rfpr = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(rfpr["ok"])
                self.assertFalse(os.path.exists(dirty_cookie))
                self.assertEqual(rfpr["fingerprint"]["browser_pref"], "edge")
                self.assertNotEqual(rfpr["fingerprint"]["seed"], orig_seed)

                # v2.4 fp_mode switch + unlogged swap_ip_retry + logged-in hard refusal
                c.request("POST", "/api/slot/fingerprint/update", body=json.dumps({"slot_id": "slot-1", "fp_mode": "multi_spoof"}), headers=auth_hdr)
                rfpm = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(rfpm["ok"])
                self.assertEqual(rfpm["fingerprint"]["fp_mode"], "multi_spoof")

                # Add a fresh standby IP and swap unlogged slot-1 to it
                c.request("POST", "/api/routes/save", body=json.dumps({
                    "label": "Fresh-Swap-IP",
                    "mode": "bridge",
                    "expected_exit_ip": "1.2.3.5",
                    "upstream_raw": "1.2.3.5:10800:su:sp",
                    "tz": "Asia/Tokyo",
                }), headers=auth_hdr)
                sw_pool = json.loads(c.getresponse().read().decode("utf-8"))["item"]
                c.request("POST", "/api/slot/swap_ip_retry", body=json.dumps({
                    "slot_id": "slot-1",
                    "pool_id": sw_pool["id"],
                    "relaunch": False,
                }), headers=auth_hdr)
                rsw = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(rsw["ok"])
                self.assertEqual(rsw["new_ip"], "1.2.3.5")
                self.assertEqual(state.store.get("slot-1")["expected_exit_ip"], "1.2.3.5")

                # Once slot-1 is logged in, swap_ip_retry MUST refuse with 400 to prevent cross-account taint
                pdir_1 = config.slot_paths("slot-1", sdir)["profile_dir"]
                os.makedirs(pdir_1, exist_ok=True)
                with open(os.path.join(pdir_1, ".claude.json"), "w", encoding="utf-8") as cf:
                    cf.write('{"oauthAccount":{"emailAddress":"logged@example.com"}}')
                c.request("POST", "/api/slot/swap_ip_retry", body=json.dumps({
                    "slot_id": "slot-1", "mode": "bridge", "expected_exit_ip": "1.2.3.4",
                    "upstream_raw": "1.2.3.4:10800:u:p", "relaunch": False,
                }), headers=auth_hdr)
                rsw_deny = c.getresponse()
                rsw_deny.read()
                self.assertEqual(rsw_deny.status, 400)

                # v2.5 batch standby IP pool probe_all handles empty pool cleanly
                c.request("POST", "/api/routes/probe_all", body="{}", headers=auth_hdr)
                rpa = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(rpa["ok"])
                self.assertEqual(rpa["total"], 0)
                self.assertEqual(rpa["passed"], 0)
                self.assertEqual(rpa["failed"], 0)
                self.assertEqual(rpa["results"], [])

                # v2.7 Cowork disable toggle updates prefs & slots cleanly
                c.request("POST", "/api/cowork/toggle", body=json.dumps({"enabled": False}), headers=auth_hdr)
                rcw0 = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(rcw0["ok"])
                self.assertFalse(rcw0["disable_cowork"])
                c.request("POST", "/api/cowork/toggle", body=json.dumps({"enabled": True}), headers=auth_hdr)
                rcw1 = json.loads(c.getresponse().read().decode("utf-8"))
                self.assertTrue(rcw1["ok"])
                self.assertTrue(rcw1["disable_cowork"])
                c.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_v2_account_quota_route_hits_and_disk_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            slots_dir = os.path.join(tmp, "slots")
            slot = {"id": "slot-q", "name": "Quota Slot", "mode": "mihomo", "local_port": 18220, "expected_exit_ip": "8.8.8.8"}
            paths = config.slot_paths("slot-q", slots_dir)
            os.makedirs(paths["profile_dir"], exist_ok=True)
            os.makedirs(paths["user_data_dir"], exist_ok=True)
            os.makedirs(paths["mihomo_dir"], exist_ok=True)

            with open(os.path.join(paths["profile_dir"], ".claude.json"), "w", encoding="utf-8") as f:
                json.dump({"oauthAccount": {"emailAddress": "alice@example.com", "displayName": "Alice", "billingType": "stripe_subscription"}}, f)
            with open(os.path.join(paths["profile_dir"], ".credentials.json"), "w", encoding="utf-8") as f:
                json.dump({"claudeAiOauth": {"accessToken": "tok-demo", "subscriptionType": "max", "rateLimitTier": "default_claude_max_5x"}}, f)
            with open(os.path.join(paths["user_data_dir"], "plan-usage-history.json"), "w", encoding="utf-8") as f:
                json.dump({"version": 1, "samples": [{"t": 1700000000000, "u": {}}, {"t": 1700000090000, "org": "org-1", "u": {"fh": 34, "sd": 58}}]}, f)

            info = slot_account.read_slot_account_info(slot, slots_dir)
            self.assertEqual(info["email"], "alice@example.com")
            self.assertEqual(info["plan_label"], "Max 5x")
            self.assertTrue(info["quota"]["available"])
            self.assertEqual(info["quota"]["five_hour_pct"], 34)
            self.assertEqual(info["quota"]["seven_day_pct"], 58)
            self.assertTrue(info["folder"]["exists"])

            # Offline refresh falls back cleanly to local desktop snapshot without leaking host IP
            ref = slot_account.refresh_slot_quota_live(slot, slots_dir)
            self.assertTrue(ref["ok"])
            self.assertEqual(ref["account"]["quota"]["five_hour_pct"], 34)

            # Route hits aggregation from Mihomo logs
            with open(os.path.join(paths["mihomo_dir"], "mihomo.log"), "w", encoding="utf-8") as f:
                f.write(
                    'time="2026-12-16T05:00:01Z" level=info msg="[TCP] 127.0.0.1:50001 --> api.anthropic.com:443 match DomainSuffix(anthropic.com) using CLAUDE-DEDICATED[US-Home]"\n'
                    'time="2026-12-16T05:00:02Z" level=info msg="[TCP] 127.0.0.1:50002 --> google.com:443 match Match() using SLOT-PROXY[US-Home]"\n'
                    'time="2026-12-16T05:00:03Z" level=info msg="[TCP] 127.0.0.1:50003 --> downloads.claude.ai:443 match DomainSuffix(downloads.claude.ai) using REJECT"\n'
                )
            hits = slot_account.get_slot_route_hits(slot, slots_dir)
            self.assertTrue(hits["ok"])
            self.assertEqual(hits["counts"]["total"], 3)
            self.assertEqual(hits["counts"]["claude"], 2)
            self.assertEqual(hits["counts"]["blocked"], 1)
            self.assertTrue(any(h["host"] == "google.com" and "SLOT-PROXY" in h["target"] for h in hits["all_hits"]))

            # Disk & safe archive inventory scan
            arch_dir = os.path.join(tmp, "cleanup-archive-20261216-050000")
            os.makedirs(arch_dir, exist_ok=True)
            with open(os.path.join(arch_dir, "sample.bin"), "wb") as f:
                f.write(b"x" * 2048)
            disk = slot_account.scan_disk_and_archives([slot], slots_dir=slots_dir, repo_root=tmp)
            self.assertTrue(disk["ok"])
            self.assertEqual(len(disk["archives"]), 1)

    def test_v2_subscription_parser_store_latency_and_chain_compose(self):
        ui = subscription_store.parse_subscription_userinfo("upload=1073741824; download=2147483648; total=10737418240; expire=1800000000")
        self.assertEqual(ui["used_gb"], 3.0)
        self.assertEqual(ui["total_gb"], 10.0)
        self.assertEqual(ui["used_pct"], 30.0)
        self.assertTrue(len(ui["expire_str"]) == 10)

        sample_yaml = """proxies:
  - {name: "US-West-01", type: trojan, server: 1.2.3.4, port: 443, password: "p1"}
  - name: "SG-Node-02"
    type: vless
    server: 1.2.3.5
    port: 8443
    uuid: "placeholder-not-uuid"
proxy-groups:
  - name: AUTO
    type: select
"""
        nodes = subscription_store.parse_clash_proxies_yaml(sample_yaml)
        self.assertEqual(len(nodes), 2)
        self.assertEqual(nodes[0]["region_code"], "US")
        self.assertEqual(nodes[1]["region_code"], "SG")

        chained = subscription_store.compose_chained_mihomo_yaml(nodes[0]["raw_yaml"], nodes[0]["name"], "1.2.3.5:10800:user:pass")
        _, landing = slot_mihomo.normalize_and_extract_proxy_names(chained)
        self.assertEqual(landing, ["Residential-Exit"])
        self.assertIn('dialer-proxy: "US-West-01"', chained)

        direct_single = subscription_store.compose_direct_sub_mihomo_yaml(nodes[0]["raw_yaml"], nodes[0]["name"])
        _, direct_names = slot_mihomo.normalize_and_extract_proxy_names(direct_single)
        self.assertEqual(direct_names, ["US-West-01"])

        # Multi-line block YAML node (name on line 1 or line 2+) MUST preserve indentation through direct compose & Mihomo config build
        direct_block = subscription_store.compose_direct_sub_mihomo_yaml(nodes[1]["raw_yaml"], nodes[1]["name"])
        built_ym, built_names = slot_mihomo.build_mihomo_config_yaml(18299, direct_block)
        self.assertEqual(built_names, ["SG-Node-02"])
        self.assertIn("    type: vless", built_ym)

        # Unquoted dialer-proxy with spaces MUST NOT leak relay into landing group; block YAML with name on line 2 MUST parse
        spaced_chain = (
            "  - type: trojan\n"
            "    name: US Relay 01\n"
            "    server: 1.2.3.4\n"
            "    port: 443\n"
            "    password: p1\n"
            "  - type: socks5\n"
            "    name: Home Exit\n"
            "    server: 1.2.3.5\n"
            "    port: 10800\n"
            "    dialer-proxy: US Relay 01\n"
        )
        _, spaced_landing = slot_mihomo.normalize_and_extract_proxy_names(spaced_chain)
        self.assertEqual(spaced_landing, ["Home Exit"])

        # Direct & chained composers MUST reject nodes carrying dangling dialer-proxy; chained composer MUST avoid Residential-Exit collision
        with self.assertRaises(ValueError):
            subscription_store.compose_direct_sub_mihomo_yaml("  - {name: Bad, type: socks5, server: 1.2.3.4, port: 1080, dialer-proxy: Hop}", "Bad")
        with self.assertRaises(ValueError):
            subscription_store.compose_chained_mihomo_yaml("  - {name: BadR, type: trojan, server: 1.2.3.4, port: 443, dialer-proxy: Hop}", "BadR", "1.2.3.5:10800:u:p")
        no_collide = subscription_store.compose_chained_mihomo_yaml(
            '  - {name: "Residential-Exit", type: trojan, server: 1.2.3.4, port: 443, password: p}',
            "Residential-Exit",
            "1.2.3.5:10800:u:p",
        )
        _, nc_landing = slot_mihomo.normalize_and_extract_proxy_names(no_collide)
        self.assertEqual(nc_landing, ["Residential-Exit-Hop"])

        # Real-world Clash flow mappings: space after `{`, nested `{...}` opts, quoted keys, `proxy-groups:` before `proxies:`, and Traditional Chinese regions
        spaced_flow_yaml = """proxy-groups:
  - name: AUTO
    type: select
    proxies:
      - "🇺🇸 美國 Node, 01"
rules:
  - MATCH,AUTO
proxies:
  - { name: "Info Notice", type: direct }
  - { name: "🇺🇸 美國 Node, 01", server: 1.2.3.4, port: 443, type: vless, uuid: "placeholder-not-uuid", reality-opts: { public-key: "pub", short-id: "1234" }, udp: true }
  - { "name": "🇩🇪 德國 02", "server": "1.2.3.5", "port": 8443, "type": "trojan", "password": "p2", "ws-opts": { "path": "/ws", "headers": { "Host": "example.com" } } }
"""
        sf_nodes = subscription_store.parse_clash_proxies_yaml(spaced_flow_yaml)
        self.assertEqual(len(sf_nodes), 2)
        self.assertEqual(sf_nodes[0]["name"], "🇺🇸 美國 Node, 01")
        self.assertEqual(sf_nodes[0]["region_code"], "US")
        self.assertEqual(sf_nodes[1]["name"], "🇩🇪 德國 02")
        self.assertEqual(sf_nodes[1]["region_code"], "DE")
        sf_direct = subscription_store.compose_direct_sub_mihomo_yaml(sf_nodes[0]["raw_yaml"], sf_nodes[0]["name"])
        _, sf_names = slot_mihomo.normalize_and_extract_proxy_names(sf_direct)
        self.assertEqual(sf_names, ["🇺🇸 美國 Node, 01"])

        # Universal formats: Clash JSON, bare-dash block YAML, HTML error hint, and Base64 multi-protocol URI list
        json_sub = json.dumps({"proxies": [{"name": "JP-JSON", "type": "trojan", "server": "1.2.3.4", "port": 443, "password": "pw"}]})
        jn = subscription_store.parse_clash_proxies_yaml(json_sub)
        self.assertEqual([(n["name"], n["region_code"]) for n in jn], [("JP-JSON", "JP")])

        bare_dash_yaml = "Proxy:\n  -\n    name: SG-Bare\n    type: socks5\n    server: 1.2.3.5\n    port: 1080\n"
        bn = subscription_store.parse_clash_proxies_yaml(bare_dash_yaml)
        self.assertEqual(bn[0]["name"], "SG-Bare")

        with self.assertRaises(ValueError) as html_cm:
            subscription_store.parse_clash_proxies_yaml("<!DOCTYPE html><html><body>Login</body></html>")
        self.assertIn("HTML", str(html_cm.exception))

        vm_json = base64.b64encode(json.dumps({
            "ps": "US-VMess-01", "add": "1.2.3.4", "port": "443", "id": "demo-not-uuid",
            "aid": "0", "net": "ws", "path": "/ws", "host": "cdn.example.com", "tls": "tls",
        }).encode()).decode()
        ss_cred = base64.b64encode(b"aes-256-gcm:demo-ss-pass").decode()
        sep = "://"
        uri_lines = "\n".join([
            f"vmess{sep}{vm_json}",
            f"vless{sep}demo-not-uuid@1.2.3.4:443?security=reality&sni=example.com&pbk=PUBKEY&sid=abcd&fp=chrome&flow=xtls-rprx-vision#SG-Reality",
            f"trojan{sep}pass123@1.2.3.5:8443?sni=example.com#JP-Trojan",
            f"ss{sep}{ss_cred}@1.2.3.4:8388#UK-SS",
            f"hy2{sep}hy2pass@1.2.3.5:443?sni=example.com&obfs=salamander&obfs-password=op#DE-Hy2",
            f"tuic{sep}demo-uid:tuicpass@1.2.3.4:443?sni=example.com&alpn=h3#CA-Tuic",
            f"socks5{sep}u:p@1.2.3.5:10800#AU-Socks",
        ])
        b64_sub = base64.b64encode(uri_lines.encode("utf-8")).decode("ascii")
        unodes = subscription_store.parse_clash_proxies_yaml(b64_sub)
        self.assertEqual(len(unodes), 7)
        self.assertEqual([n["type"] for n in unodes], ["vmess", "vless", "trojan", "ss", "hysteria2", "tuic", "socks5"])
        self.assertEqual([n["region_code"] for n in unodes], ["US", "SG", "JP", "UK", "DE", "CA", "AU"])
        # Verify converted URI node round-trips cleanly through Mihomo direct & chain composers
        u_dir = subscription_store.compose_direct_sub_mihomo_yaml(unodes[1]["raw_yaml"], unodes[1]["name"])
        _, u_names = slot_mihomo.build_mihomo_config_yaml(18298, u_dir)
        self.assertEqual(u_names, ["SG-Reality"])
        u_chain = subscription_store.compose_chained_mihomo_yaml(unodes[2]["raw_yaml"], unodes[2]["name"], "1.2.3.5:10800:u:p")
        _, u_cnames = slot_mihomo.build_mihomo_config_yaml(18298, u_chain)
        self.assertEqual(u_cnames, ["Residential-Exit"])

        # Encrypted SubscriptionStore + HTTP fetch + TCP latency test against local listener
        tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_srv.bind(("127.0.0.1", 0))
        tcp_srv.listen(4)
        tcp_port = tcp_srv.getsockname()[1]

        sub_yaml_bytes = f'proxies:\n  - {{name: "JP-Local", type: trojan, server: 127.0.0.1, port: {tcp_port}, password: "secret-sub-pwd"}}\n'.encode("utf-8")

        class _SubSrv(BaseHTTPRequestHandler):
            def log_message(self, *a): return
            def do_GET(self):
                self.send_response(200)
                self.send_header("Subscription-Userinfo", "upload=1073741824; download=1073741824; total=10737418240; expire=1800000000")
                self.send_header("Content-Length", str(len(sub_yaml_bytes)))
                self.end_headers()
                self.wfile.write(sub_yaml_bytes)

        http_srv = ThreadingHTTPServer(("127.0.0.1", 0), _SubSrv)
        hport = http_srv.server_address[1]
        threading.Thread(target=http_srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                store = subscription_store.SubscriptionStore(os.path.join(tmp, "subscriptions.json"))
                sub = store.add_subscription(name="TestSub", url=f"http://127.0.0.1:{hport}/sub?token=secret-token-xyz", allow_loopback=True)
                self.assertEqual(sub["node_count"], 1)
                self.assertEqual(sub["userinfo"]["used_gb"], 2.0)

                # Verify zero plaintext URL or node password on disk
                with open(os.path.join(tmp, "subscriptions.json"), "r", encoding="utf-8") as f:
                    disk_txt = f.read()
                self.assertNotIn("secret-token-xyz", disk_txt)
                self.assertNotIn("secret-sub-pwd", disk_txt)

                # Default SSRF-protected latency check refuses 127.0.0.1 (-1); allow_loopback=True measures local listener
                lat_ssrf = store.test_subscription_latencies(sub["id"])
                self.assertEqual(lat_ssrf["latencies"]["JP-Local"], -1)
                lat = store.test_subscription_latencies(sub["id"], allow_loopback=True)
                self.assertTrue(lat["ok"])
                self.assertGreaterEqual(lat["latencies"]["JP-Local"], 1)
                self.assertTrue(store.remove(sub["id"]))
        finally:
            http_srv.shutdown()
            http_srv.server_close()
            tcp_srv.close()

    def test_v22_desktop_app_dispatcher_and_self_test(self):
        # Verify build_internal_cmd handles both Lite source mode and Frozen App mode
        cmd_lite = platform_util.build_internal_cmd("slot_watchdog", ["--slot", "slot-1"], frozen_override=False)
        self.assertTrue(cmd_lite[1].endswith("slot_watchdog.py"))
        self.assertEqual(cmd_lite[2:], ["--slot", "slot-1"])

        cmd_frozen = platform_util.build_internal_cmd("slot_watchdog", ["--slot", "slot-1"], frozen_override=True)
        self.assertEqual(cmd_frozen[0], sys.executable)
        self.assertEqual(cmd_frozen[1:], ["--internal-slot_watchdog", "--slot", "slot-1"])

        # Verify desktop_app.py --internal-self-test passes cleanly (including Windows --windowed sys.stdout=None!)
        sys.path.insert(0, REPO_ROOT)
        try:
            import desktop_app
            self.assertEqual(desktop_app.main(["--internal-self-test"]), 0)
            orig_out, orig_err = sys.stdout, sys.stderr
            try:
                sys.stdout = None
                sys.stderr = None
                self.assertEqual(desktop_app.main(["--internal-self-test"]), 0)
            finally:
                sys.stdout, sys.stderr = orig_out, orig_err
        finally:
            if REPO_ROOT in sys.path:
                sys.path.remove(REPO_ROOT)

        # Verify Windows shortcut scanner explicitly forces UTF-8 console output (no Chinese mojibake)
        with open(os.path.join(CORE_DIR, "env_cleaner.py"), "r", encoding="utf-8") as f:
            ec_src = f.read()
        self.assertIn("[System.Text.Encoding]::UTF8", ec_src)

    def test_v23_os_adaptive_fingerprint_browser_and_reset(self):
        slot = {
            "id": "slot-fp",
            "name": "US Signup",
            "mode": "external",
            "local_port": 18255,
            "expected_exit_ip": "8.8.8.8",
            "tz": "America/Los_Angeles",
            "lang": "en-US",
        }
        geo_us = {"ok": True, "country": "US", "countryCode": "US", "city": "Los Angeles", "timezone": "America/Los_Angeles", "lat": 34.0522, "lon": -118.2437}
        geo_sg = {"ok": True, "country": "SG", "countryCode": "SG", "city": "Singapore", "timezone": "Asia/Singapore", "lat": 1.3521, "lon": 103.8198}

        # 1) Strictly OS-adaptive: Windows gets Win32 + Direct3D11 ANGLE; macOS gets MacIntel + Apple Metal Retina 2x
        fp_win = slot_browser_fp.generate_slot_fingerprint(slot, geo=geo_us, os_kind="windows", seed=123456)
        self.assertEqual(fp_win["platform"], "Win32")
        self.assertIn("Direct3D11", fp_win["webgl_renderer"])
        self.assertNotIn("Apple", fp_win["webgl_renderer"])
        self.assertEqual(fp_win["timezone"], "America/Los_Angeles")
        self.assertEqual(fp_win["locale"], "en-US")
        self.assertLessEqual(fp_win["device_memory"], 8)

        fp_mac = slot_browser_fp.generate_slot_fingerprint(slot, geo=geo_sg, os_kind="macos", seed=123456)
        self.assertEqual(fp_mac["platform"], "MacIntel")
        self.assertIn("Apple M", fp_mac["webgl_renderer"])
        self.assertNotIn("Direct3D11", fp_mac["webgl_renderer"])
        self.assertEqual(fp_mac["device_pixel_ratio"], 2.0)
        self.assertEqual(fp_mac["timezone"], "Asia/Singapore")
        self.assertEqual(fp_mac["locale"], "en-SG")

        # 2) Persistence & dynamic geo sync across reloads, plus deterministic stealth JS (no global leaks)
        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            fp1 = slot_browser_fp.ensure_slot_fingerprint(slot, slots_dir=sdir, geo=geo_us)
            fp2 = slot_browser_fp.ensure_slot_fingerprint(slot, slots_dir=sdir, geo=geo_us)
            self.assertEqual(fp1["seed"], fp2["seed"])
            self.assertEqual(fp1["webgl_renderer"], fp2["webgl_renderer"])

            init_js = slot_browser_fp.build_stealth_init_js(fp1)
            self.assertIn(fp1["platform"], init_js)
            self.assertIn("getBoundingClientRect", init_js)
            self.assertIn("RTCPeerConnection", init_js)
            self.assertNotIn("window.__sbclaude", init_js)

            # 3) Default URL MUST be https://ip.net.coffee and NEVER auto-open claude.ai!
            self.assertEqual(slot_browser_fp.DEFAULT_CHECK_URL, "https://ip.net.coffee")
            args_direct = slot_watchdog.build_isolated_browser_args(slot, "chrome", slots_dir=sdir, fp=fp1)
            self.assertEqual(args_direct[-1], "https://ip.net.coffee")
            self.assertFalse(any("claude.ai" in a for a in args_direct))
            self.assertNotIn("--enable-automation", args_direct)

            # When CDP port is set, opens about:blank first & binds strictly to 127.0.0.1
            args_cdp = slot_watchdog.build_isolated_browser_args(slot, "chrome", slots_dir=sdir, fp=fp1, cdp_port=45123)
            self.assertIn("--remote-debugging-port=45123", args_cdp)
            self.assertIn("--remote-debugging-address=127.0.0.1", args_cdp)
            self.assertEqual(args_cdp[-1], "about:blank")

            # 4) CDP command audit: MUST NEVER include Runtime.enable!
            cmds = slot_browser_fp.build_target_cdp_commands(fp1, init_js, navigate_url="https://ip.net.coffee")
            methods = [m for m, _ in cmds]
            self.assertNotIn("Runtime.enable", methods)
            self.assertIn("Page.addScriptToEvaluateOnNewDocument", methods)
            self.assertIn("Emulation.setTimezoneOverride", methods)
            self.assertIn("Emulation.setLocaleOverride", methods)
            self.assertIn("Emulation.setGeolocationOverride", methods)
            self.assertEqual(cmds[-1], ("Page.navigate", {"url": "https://ip.net.coffee"}))

            # 5) Pure-stdlib RFC6455 WebSocket frame encode/decode round-trip (short & extended >126 bytes)
            for msg in (b'{"id":1,"method":"Page.enable"}', b"A" * 512):
                framed = slot_browser_fp.encode_ws_client_frame(msg, opcode=0x1, mask_key=b"\x12\x34\x56\x78")
                decoded = slot_browser_fp.decode_ws_frame_from_bytes(framed)
                self.assertIsNotNone(decoded)
                op, payload, rem = decoded
                self.assertEqual(op, 0x1)
                self.assertEqual(payload, msg)
                self.assertEqual(rem, b"")

            # 6) One-click failed-signup browser reset wipes ONLY browser-data & rolls new seed while keeping desktop-data
            paths = config.slot_paths("slot-fp", sdir)
            os.makedirs(paths["user_data_dir"], exist_ok=True)
            keep_desktop = os.path.join(paths["user_data_dir"], "keep.txt")
            with open(keep_desktop, "w", encoding="utf-8") as f:
                f.write("desktop-safe")
            slot_watchdog.seed_isolated_browser_prefs(slot, slots_dir=sdir, fp=fp1)
            pref_p = os.path.join(paths["browser_data_dir"], "Default", "Preferences")
            self.assertTrue(os.path.isfile(pref_p))
            with open(pref_p, "r", encoding="utf-8") as f:
                seeded = json.load(f)
            self.assertIn("US Signup", seeded["profile"]["name"])

            rst = slot_watchdog.reset_slot_fingerprint_browser(slot, slots_dir=sdir, geo=geo_us, relaunch=False)
            self.assertTrue(rst["ok"])
            self.assertFalse(os.path.exists(pref_p))
            self.assertTrue(os.path.isfile(keep_desktop))
            self.assertNotEqual(rst["fingerprint"]["seed"], fp1["seed"])

            # 7) Internal frozen dispatcher supports --internal-slot_browser_fp
            cmd_fp = platform_util.build_internal_cmd("slot_browser_fp", ["--slot", "slot-fp"], frozen_override=True)
            self.assertEqual(cmd_fp[1:], ["--internal-slot_browser_fp", "--slot", "slot-fp"])

    def test_v24_vm_grade_hardening_dual_mode_audit_env_mihomo_purity(self):
        slot = {
            "id": "slot-vm",
            "name": "VM Hardened",
            "mode": "external",
            "local_port": 18266,
            "expected_exit_ip": "8.8.8.8",
            "tz": "America/Los_Angeles",
            "lang": "en-US",
        }
        # 1) Dual-mode stealth_native (default) vs multi_spoof (with Blob Worker sync)
        fp_native = slot_browser_fp.generate_slot_fingerprint(slot, os_kind="windows", seed=777)
        self.assertEqual(fp_native["fp_mode"], "stealth_native")
        js_native = slot_browser_fp.build_stealth_init_js(fp_native)
        self.assertIn("getBattery", js_native)
        self.assertIn("enumerateDevices", js_native)
        self.assertIn('if (C.mode !== "multi_spoof") return;', js_native)

        fp_multi = slot_browser_fp.generate_slot_fingerprint(slot, os_kind="macos", fp_mode="multi_spoof", seed=777)
        self.assertEqual(fp_multi["fp_mode"], "multi_spoof")
        js_multi = slot_browser_fp.build_stealth_init_js(fp_multi)
        self.assertIn("WrappedWorker", js_multi)
        self.assertIn("importScripts(", js_multi)

        # 2) Browser socket audit: allows slot port + loopback CDP (both directions), blocks other ports & public IPs
        self.assertTrue(slot_audit.classify_tcp_connection("127.0.0.1", 18266, "Established", 18266)[0])
        self.assertTrue(
            slot_audit.classify_tcp_connection(
                "127.0.0.1", 59123, "Established", 18266,
                local_addr="127.0.0.1", local_port=45123, extra_loopback_ports=(45123,),
            )[0]
        )
        self.assertFalse(
            slot_audit.classify_tcp_connection(
                "127.0.0.1", 7890, "Established", 18266,
                local_addr="127.0.0.1", local_port=59124, extra_loopback_ports=(45123,),
            )[0]
        )
        self.assertFalse(
            slot_audit.classify_tcp_connection(
                "160.79.104.10", 443, "Established", 18266,
                local_addr="192.168.1.1", local_port=59125, extra_loopback_ports=(45123,),
            )[0]
        )
        # Non-browser roles (extra_loopback_ports=()) must NOT pass CDP loopback sockets
        self.assertFalse(
            slot_audit.classify_tcp_connection(
                "127.0.0.1", 59123, "Established", 18266,
                local_addr="127.0.0.1", local_port=45123, extra_loopback_ports=(),
            )[0]
        )

        # 3) Virtual sandbox env isolation (blank gitconfig, XDG, full proxy vars; never clobbers USERPROFILE/HOME)
        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            env = slot_watchdog.build_slot_process_env(slot, slots_dir=sdir)
            paths = config.slot_paths("slot-vm", sdir)
            self.assertTrue(os.path.isfile(paths["gitconfig_path"]))
            self.assertEqual(env["GIT_CONFIG_GLOBAL"], paths["gitconfig_path"])
            self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(env["XDG_CACHE_HOME"], paths["xdg_cache_dir"])
            self.assertEqual(env["PIP_PROXY"], "http://127.0.0.1:18266")
            self.assertEqual(env["UV_HTTPS_PROXY"], "http://127.0.0.1:18266")
            self.assertEqual(env["LC_ALL"], "en_US.UTF-8")

        # 4) Mihomo hardened rules include full UDP reject, CGNAT 100.64.0.0/10 reject, and domestic DoH reject
        ym, _ = slot_mihomo.build_mihomo_config_yaml(18266, "1.2.3.4:10800:u:p")
        self.assertIn("NETWORK,UDP,REJECT", ym)
        self.assertIn("IP-CIDR,100.64.0.0/10,REJECT,no-resolve", ym)
        self.assertIn("DOMAIN-SUFFIX,dns.alidns.com,REJECT", ym)

        # 5) IP Purity classification + live loopback purity_check
        self.assertEqual(slot_guard.assess_ip_purity({"ok": True, "blocked": False, "country": "US", "hosting": False, "proxy": False})["purity"], "clean")
        self.assertEqual(slot_guard.assess_ip_purity({"ok": True, "blocked": False, "country": "US", "hosting": True, "proxy": False})["purity"], "warn")
        self.assertEqual(slot_guard.assess_ip_purity({"ok": False, "blocked": True, "country": "CN", "hosting": False, "proxy": False})["purity"], "risk")

        class _PurityMockSrv(BaseHTTPRequestHandler):
            def log_message(self, *a): return
            def do_GET(self):
                if self.path == "/ip":
                    self.send_response(200); self.end_headers(); self.wfile.write(b"8.8.8.8")
                elif self.path == "/geo-clean":
                    body = json.dumps({"status": "success", "countryCode": "US", "regionName": "CA", "city": "LA", "timezone": "America/Los_Angeles", "isp": "Home Fiber", "hosting": False, "proxy": False, "mobile": False}).encode()
                    self.send_response(200); self.end_headers(); self.wfile.write(body)
                elif self.path == "/geo-dc":
                    body = json.dumps({"status": "success", "countryCode": "US", "regionName": "CA", "city": "LA", "timezone": "America/Los_Angeles", "isp": "Cloud VPS", "hosting": True, "proxy": False, "mobile": False}).encode()
                    self.send_response(200); self.end_headers(); self.wfile.write(body)
                else:
                    self.send_response(200); self.end_headers(); self.wfile.write(b"ok")

        psrv = ThreadingHTTPServer(("127.0.0.1", 0), _PurityMockSrv)
        pport = psrv.server_address[1]
        threading.Thread(target=psrv.serve_forever, daemon=True).start()
        mh = _MockHttpProxy()
        threading.Thread(target=mh.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                sdir = os.path.join(tmp, "slots")
                slot_live = dict(slot, local_port=mh.port)
                r_clean = slot_audit.run_slot_purity_check(
                    slot_live, slots_dir=sdir,
                    geo_url_override=f"http://127.0.0.1:{pport}/geo-clean",
                    endpoints=(f"http://127.0.0.1:{pport}/ok",),
                    probe_urls=(f"http://127.0.0.1:{pport}/ip", f"http://127.0.0.1:{pport}/ip"),
                )
                self.assertTrue(r_clean["ready"])
                self.assertEqual(r_clean["grade"], "clean")

                r_dc = slot_audit.run_slot_purity_check(
                    slot_live, slots_dir=sdir,
                    geo_url_override=f"http://127.0.0.1:{pport}/geo-dc",
                    endpoints=(f"http://127.0.0.1:{pport}/ok",),
                    probe_urls=(f"http://127.0.0.1:{pport}/ip", f"http://127.0.0.1:{pport}/ip"),
                )
                self.assertFalse(r_dc["ready"])
                self.assertEqual(r_dc["grade"], "warn")
        finally:
            mh.shutdown(); mh.server_close()
            psrv.shutdown(); psrv.server_close()

    def test_v241_encoding_firewall_prefix_and_mojibake_regression(self):
        """Permanent regression guard for Windows firewall prefix parity, GBK/UTF-8 decoding, script line endings, and UI audit fields."""
        def _read_txt(p: str, enc: str = "utf-8") -> str:
            with open(p, "r", encoding=enc) as f:
                return f.read()

        def _read_bin(p: str) -> bytes:
            with open(p, "rb") as f:
                return f.read()

        # 1) Windows firewall prefix MUST match across slot_guard.py, Apply-Firewall-Lock.ps1, and Revert-SystemChanges.ps1
        sg_src = _read_txt(os.path.join(CORE_DIR, "slot_guard.py"))
        fw_ps1 = _read_txt(os.path.join(REPO_ROOT, "scripts", "windows", "Apply-Firewall-Lock.ps1"), "utf-8-sig")
        rv_ps1 = _read_txt(os.path.join(REPO_ROOT, "scripts", "windows", "Revert-SystemChanges.ps1"), "utf-8-sig")
        self.assertIn('prefix = f"SBClaude_{sid}_"', sg_src)
        self.assertNotIn("SBSBClaude_", sg_src)
        self.assertIn('$prefix = "SBClaude_${SlotId}_"', fw_ps1)
        self.assertIn("'SBClaude_*'", rv_ps1)

        # 2) Smart console bytes decoder handles BOTH UTF-8 and Windows GBK/CP936 Chinese cleanly
        utf8_cn = "Windows IP 配置：已成功刷新 DNS 解析缓存。".encode("utf-8")
        self.assertEqual(platform_util._decode_console_bytes(utf8_cn), "Windows IP 配置：已成功刷新 DNS 解析缓存。")
        if platform_util.IS_WINDOWS:
            gbk_cn = "已成功刷新 DNS 解析缓存。".encode("gbk")
            dec = platform_util._decode_console_bytes(gbk_cn)
            self.assertNotIn("\ufffd", dec)

        # 3) Script encodings: .ps1 single UTF-8 BOM + CRLF; .bat/.cmd no BOM + pure CRLF (+ chcp 65001 if non-ASCII); .sh/.command pure LF + no BOM
        for rel in ("scripts/windows/Apply-Firewall-Lock.ps1", "scripts/windows/Create-Shortcuts.ps1", "scripts/windows/Revert-SystemChanges.ps1"):
            raw = _read_bin(os.path.join(REPO_ROOT, rel))
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), f"{rel} missing UTF-8 BOM")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf\xef\xbb\xbf"), f"{rel} has double BOM")
            self.assertNotIn("\ufffd", raw.decode("utf-8-sig"))
        for rel in ("启动-网页轻量版.bat", "一键创建桌面快捷方式.bat", "scripts/windows/block-dirty-browser.cmd"):
            raw = _read_bin(os.path.join(REPO_ROOT, rel))
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"{rel} must not have UTF-8 BOM")
            self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"), f"{rel} must use pure CRLF")
            txt = raw.decode("utf-8")
            if any(ord(c) > 127 for c in txt):
                self.assertIn("chcp 65001", txt.lower(), f"{rel} with Chinese must set chcp 65001")
        for rel in ("start-macos.command", "start-web-macos.command", "scripts/macos/create_app_launchers.sh", "scripts/macos/apply_pf_lock.sh", "scripts/macos/revert_system_changes.sh", "scripts/macos/block-dirty-browser.sh"):
            raw = _read_bin(os.path.join(REPO_ROOT, rel))
            self.assertNotIn(b"\r", raw, f"{rel} must use pure LF")
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"{rel} must not have UTF-8 BOM")

        # 4) UI deep-audit card renders it.name || it.title, escJs escapes Windows backslashes, and auto firewall prompt modal is wired
        app_js = _read_txt(os.path.join(REPO_ROOT, "ui", "app.js"))
        idx_html = _read_txt(os.path.join(REPO_ROOT, "ui", "index.html"))
        self.assertIn("esc(it.name || it.title", app_js)
        self.assertIn("function escJs(", app_js)
        self.assertIn("openArchiveFolder('${escJs(ar.path)}')", app_js)
        self.assertIn('id="fwPromptModal"', idx_html)
        self.assertIn('id="chkFwCreateShortcuts"', idx_html)
        self.assertIn("function openFirewallPrompt(", app_js)
        self.assertIn("async function confirmFirewallPrompt(", app_js)
        self.assertIn("async function runAutoPrepareSlot(", app_js)
        self.assertIn("async function pasteAndDeliverClaudeUri(", app_js)
        self.assertIn("async function unlockAndRestartSlot(", app_js)
        self.assertIn("async function probeAllStandbyIps(", app_js)
        self.assertIn("COUNTRY_LANG_MAP", app_js)
        self.assertIn('id="sceneBgWrap"', idx_html)
        self.assertIn('id="panelSubDirect"', idx_html)
        self.assertIn('id="chkSubDirectConfirm"', idx_html)
        self.assertIn("px-brand-svg", idx_html)
        self.assertIn("async function detectSubDirectNode(", app_js)
        self.assertIn("function useDirectSubNodeForNewSlot(", app_js)
        self.assertIn("function toggleSceneBg(", app_js)

        # v2.6 evaluate_sub_direct_gate: hard-block restricted regions & unknown/failed geo (Fail-Closed), warn on hosting/CF, require confirm on supported
        g_blk = slot_guard.evaluate_sub_direct_gate({"ok": True, "ip": "1.2.3.4", "geo": {"ok": True, "blocked": True, "countryCode": "HK"}})
        self.assertFalse(g_blk["allow_release"])
        self.assertTrue(g_blk["blocked_region"])
        g_nogeo = slot_guard.evaluate_sub_direct_gate({"ok": True, "ip": "8.8.8.8", "geo": {"ok": False, "countryCode": ""}})
        self.assertFalse(g_nogeo["allow_release"])
        self.assertEqual(g_nogeo["verdict"], "blocked")
        g_warn = slot_guard.evaluate_sub_direct_gate({"ok": True, "ip": "8.8.8.8", "geo": {"ok": True, "blocked": False, "countryCode": "US", "purity": "warn", "purity_reasons": ["Hosting"]}, "anthropic_ok": False, "anthropic_detail": "CF"})
        self.assertTrue(g_warn["allow_release"])
        self.assertEqual(g_warn["verdict"], "warn")
        self.assertTrue(g_warn["require_risk_confirm"])
        g_ok = slot_guard.evaluate_sub_direct_gate({"ok": True, "ip": "8.8.4.4", "geo": {"ok": True, "blocked": False, "countryCode": "SG", "purity": "clean"}, "anthropic_ok": True})
        self.assertTrue(g_ok["allow_release"])
        self.assertEqual(g_ok["verdict"], "pass")

        # v2.6 slot_audit.py CLI entry has NO premature duplicate main() NameError; bridge blocks domestic DoH; browser disables mDNS
        r_aud_cli = subprocess.run([sys.executable, "-B", os.path.join(CORE_DIR, "slot_audit.py"), "--help"], capture_output=True, text=True, timeout=10)
        self.assertEqual(r_aud_cli.returncode, 0, r_aud_cli.stderr)
        self.assertIn("--probe-env-proxy", r_aud_cli.stdout)
        self.assertIn("dns.alidns.com", slot_proxy.BLOCKED_DOMAIN_SUFFIXES)
        br_args = slot_watchdog.build_isolated_browser_args(
            {"id": "slot-mdns", "name": "mDNS", "local_port": 18290, "expected_exit_ip": "8.8.8.8"},
            "chrome", slots_dir=tempfile.gettempdir(),
        )
        self.assertTrue(any("MediaRouter" in a and "DialMediaRouteProvider" in a for a in br_args))

        # 5) Exact token matching prevents `slot-1` from killing sibling `slot-10` watchdog/guardian
        self.assertTrue(slot_watchdog._cmd_matches_slot_flag("python slot_watchdog.py --slot slot-1 --guard-only", "slot-1"))
        self.assertTrue(slot_watchdog._cmd_matches_slot_flag('SBClaude.exe --internal-slot_watchdog --slot "slot-1"', "slot-1"))
        self.assertFalse(slot_watchdog._cmd_matches_slot_flag("python slot_watchdog.py --slot slot-10 --guard-only", "slot-1"))

        # 6) Apply-Firewall-Lock.ps1 uses anchored regex (prevents `work` removing `work_2` rules)
        self.assertIn("^SBClaude_", fw_ps1)
        self.assertIn("[regex]::Escape($SlotId)", fw_ps1)

        # 7) Windows provision_slot_cli works cleanly on Chinese/non-ASCII install paths with chcp 65001
        if platform_util.IS_WINDOWS:
            with tempfile.TemporaryDirectory(prefix="sbclaude-中文路径-") as cn_tmp:
                cn_slots = os.path.join(cn_tmp, "slots")
                cn_tpl = os.path.join(cn_tmp, "cli-tpl")
                os.makedirs(cn_tpl, exist_ok=True)
                with open(os.path.join(cn_tpl, "claude-cli-core.exe"), "wb") as f:
                    f.write(b"MZ-cn-cli")
                cn_slot = {"id": "slot-cn", "name": "中文测试", "mode": "external", "local_port": 18277, "expected_exit_ip": "8.8.8.8"}
                res_cn = slot_guard.provision_slot_cli(cn_slot, slots_dir=cn_slots, cli_source_dir=cn_tpl)
                shim_txt = _read_txt(os.path.join(config.slot_paths("slot-cn", cn_slots)["bin_dir"], "claude.cmd"))
                launch_txt = _read_txt(res_cn["launch_cli_script"])
                self.assertIn("chcp 65001", shim_txt.lower())
                self.assertIn("chcp 65001", launch_txt.lower())
                self.assertIn("中文路径", shim_txt)

        # 8) macOS launcher scripts include Homebrew PATH and valid Apple .iconset sizes (no invalid 64x64)
        start_mac = _read_txt(os.path.join(REPO_ROOT, "start-macos.command"))
        self.assertIn("/opt/homebrew/bin", start_mac)
        mac_app_sh = _read_txt(os.path.join(REPO_ROOT, "scripts", "macos", "create_app_launchers.sh"))
        self.assertNotIn(" 64 ", mac_app_sh)

        # 9) run_six_dim_gate populates unique `key` + `status` on all 6 dims and supports browser-guard (`require_desktop=False`)
        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            slot_b = {"id": "slot-b", "name": "Fresh Browser", "mode": "external", "local_port": 18279, "expected_exit_ip": "8.8.8.8"}
            slot_guard.provision_slot_files(slot_b, slots_dir=sdir)
            slot_guard.set_lock_state("slot-b", False, "ok", slots_dir=sdir)
            gate_b = slot_guard.run_six_dim_gate(slot_b, [slot_b], slots_dir=sdir, require_firewall=False, require_desktop=False)
            keys = [d.get("key") for d in gate_b["dims"]]
            self.assertEqual(len(keys), 6)
            self.assertEqual(len(set(keys)), 6)
            self.assertTrue(all(d.get("status") in ("ok", "warn", "err") for d in gate_b["dims"]))
            self.assertTrue(gate_b["dims"][0]["ok"])  # boundary ok without desktop binary in browser-guard mode

        # 10) _read_live_state_watchdog_pid recognizes current live PID (covers --launch-default shortcuts)
        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            paths = config.slot_paths("slot-def", sdir)
            os.makedirs(paths["root"], exist_ok=True)
            with open(paths["watchdog_state_path"], "w", encoding="utf-8") as f:
                json.dump({"slot_id": "slot-def", "watchdog_pid": os.getpid()}, f)
            self.assertEqual(slot_watchdog._read_live_state_watchdog_pid("slot-def", sdir), os.getpid())

        # 11) Frozen dispatcher recognizes --internal-slot_audit without opening GUI
        sys.path.insert(0, REPO_ROOT)
        try:
            import desktop_app
            self.assertEqual(desktop_app.main(["--internal-slot_audit"]), 0)
        finally:
            if REPO_ROOT in sys.path:
                sys.path.remove(REPO_ROOT)

    def test_v261_end_to_end_hardening_regressions(self):
        """Regression guard for v2.6.1: pure-stdlib macOS kcaes2 crypto, universal YAML/URI/hostname parser,
        SQLite auth cookie login detection, fragmented WS frames, loopback TimeWait audit, and >512KB sub POST."""
        # 1) Pure-stdlib authenticated encryption kcaes2 round-trip + tamper rejection
        mkey = "demo-master-key-hex-not-real"
        raw_secret = ("proxies:\n  - {name: 'BigSub', type: trojan, server: 1.2.3.4, port: 443}\n" * 60).encode("utf-8")
        sealed = secret_store._seal_with_master_key(mkey, raw_secret)
        self.assertTrue(sealed.startswith("kcaes2:"))
        self.assertEqual(secret_store._open_with_master_key(mkey, sealed), raw_secret)
        tampered_blob = bytearray(base64.b64decode(sealed[len("kcaes2:"):]))
        tampered_blob[-1] ^= 0x01
        tampered = "kcaes2:" + base64.b64encode(bytes(tampered_blob)).decode("ascii")
        with self.assertRaises(RuntimeError):
            secret_store._open_with_master_key(mkey, tampered)

        # 2) SLOT_NAME_RE allows harmless punctuation while blocking HTML/shell injection; parse_upstream_proxy allow_hostname
        self.assertTrue(config.SLOT_NAME_RE.match("Work (US) [Pro] + A/B & Co"))
        self.assertIsNone(config.SLOT_NAME_RE.match("Bad<script>"))
        self.assertIsNone(config.SLOT_NAME_RE.match("Bad;rm"))
        with self.assertRaises(ValueError):
            config.parse_upstream_proxy("res.example.com:10800:u:p")
        hp = config.parse_upstream_proxy("res.example.com:10800:u:p", allow_hostname=True)
        self.assertEqual((hp["host"], hp["port"], hp["username"]), ("res.example.com", 10800, "u"))
        with self.assertRaises(ValueError):
            config.parse_upstream_proxy("localhost:10800:u:p", allow_hostname=True)

        # 3) Mihomo parser: unquoted apostrophe, unquoted `#` without leading space, backslash name, single-line share URI, hostname residential proxy
        tricky_yaml = (
            "# leading comment before proxies\n"
            "proxies:\n"
            "  - {name: Bob's US, type: trojan, server: 1.2.3.4, port: 443, password: p1}\n"
            "  - name: 美国#01\n"
            "    type: socks5\n"
            "    server: 1.2.3.5\n"
            "    port: 1080\n"
            '  - {name: "US\\\\Backslash", type: http, server: 1.2.3.4, port: 8080}\n'
        )
        yml_t, names_t = slot_mihomo.build_mihomo_config_yaml(18311, tricky_yaml)
        self.assertEqual(names_t, ["Bob's US", "美国#01", "US\\Backslash"])
        self.assertIn(json.dumps("US\\Backslash", ensure_ascii=False), yml_t)

        sep = "://"
        single_uri = f"vless{sep}demo-not-uuid@1.2.3.4:443?security=reality&sni=example.com&pbk=PUB&sid=01#URI-SelfHost"
        _, uri_names = slot_mihomo.normalize_and_extract_proxy_names(single_uri)
        self.assertEqual(uri_names, ["URI-SelfHost"])

        _, host_names = slot_mihomo.normalize_and_extract_proxy_names("res.example.com:10800:u:p")
        self.assertEqual(host_names, ["Slot-Node"])

        # 4) Subscription parser & composer hardening: JSON dialer-proxy reject, trailing comment/comma, backslash relay, duplicate landing rename, proxies: [], h2/httpupgrade, Fake-IP SSRF allow
        with self.assertRaises(ValueError):
            subscription_store.compose_chained_mihomo_yaml(
                '  - {"name": "BadJ", "type": "trojan", "server": "1.2.3.4", "port": 443, "dialer-proxy": "Hop"}',
                "BadJ",
                "1.2.3.5:10800:u:p",
            )
        chained_edge = subscription_store.compose_chained_mihomo_yaml(
            '  - {name: "Relay\\\\01", type: trojan, server: 1.2.3.4, port: 443, password: p1}',
            "Relay\\01",
            '  - {name: "Relay\\\\01", type: socks5, server: 1.2.3.5, port: 10800,} # trailing note',
        )
        _, ce_names = slot_mihomo.normalize_and_extract_proxy_names(chained_edge)
        self.assertEqual(ce_names, ["Relay\\01-Landing"])
        self.assertIn(json.dumps("Relay\\01", ensure_ascii=False), chained_edge)

        with self.assertRaises(ValueError):
            subscription_store.parse_clash_proxies_yaml("proxies: []\nproxy-groups:\n  - name: AUTO\n    type: select\n")

        tr_uris = "\n".join([
            f"vless{sep}demo-uid@1.2.3.4:443?type=h2&path=/h2p&host=cdn.example.com&security=tls#US-H2",
            f"vless{sep}demo-uid@1.2.3.5:443?type=httpupgrade&path=/up&host=cdn.example.com&security=tls#SG-HU",
        ])
        tr_nodes = subscription_store.parse_clash_proxies_yaml(tr_uris)
        self.assertEqual([n["name"] for n in tr_nodes], ["US-H2", "SG-HU"])
        self.assertIn("h2-opts", tr_nodes[0]["raw_yaml"])
        self.assertIn("ws-opts", tr_nodes[1]["raw_yaml"])

        self.assertFalse(subscription_store._is_forbidden_ssrf_ip(ipaddress.ip_address("198.18.0.1")))  # Clash Fake-IP must pass
        self.assertTrue(subscription_store._is_forbidden_ssrf_ip(ipaddress.ip_address("127.0.0.1")))
        self.assertTrue(subscription_store._is_forbidden_ssrf_ip(ipaddress.ip_address("192.168.1.1")))
        self.assertTrue(subscription_store._is_forbidden_ssrf_ip(ipaddress.ip_address("10.0.0.0")))

        # 5) detect_slot_logged_in: empty Electron Cookies DB (only __cf_bm) MUST be False; real .claude.ai sessionKey MUST be True
        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            paths = config.slot_paths("slot-ck", sdir)
            ck_dir = os.path.join(paths["user_data_dir"], "Network")
            os.makedirs(ck_dir, exist_ok=True)
            ck_db = os.path.join(ck_dir, "Cookies")
            conn = sqlite3.connect(ck_db)
            conn.execute("CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT)")
            conn.execute("INSERT INTO cookies VALUES ('.claude.ai', '__cf_bm', 'cf-bot-token')")
            conn.commit()
            conn.close()
            self.assertFalse(slot_guard.detect_slot_logged_in("slot-ck", sdir)["logged_in"])

            conn = sqlite3.connect(ck_db)
            conn.execute("INSERT INTO cookies VALUES ('.claude.ai', 'sessionKey', 'sk-ant-sid-demo')")
            conn.commit()
            conn.close()
            self.assertTrue(slot_guard.detect_slot_logged_in("slot-ck", sdir)["logged_in"])

        # 6) Audit loopback TimeWait / CloseWait does not false-positive
        self.assertTrue(slot_audit.classify_tcp_connection("127.0.0.1", 59999, "TimeWait", 18101)[0])
        self.assertTrue(slot_audit.classify_tcp_connection("127.0.0.1", 59999, "CloseWait", 18101)[0])
        self.assertFalse(slot_audit.classify_tcp_connection("160.79.104.10", 443, "TimeWait", 18101)[0])

        # 7) Fragmented RFC6455 WebSocket frames reassemble cleanly in SimpleWebSocketClient.recv_text()
        part1 = b'{"id":1,"result":'
        part2 = b'{"ok":true}}'
        f1 = bytes([0x01, len(part1)]) + part1  # FIN=0, opcode=text(0x1)
        f2 = bytes([0x80, len(part2)]) + part2  # FIN=1, opcode=continuation(0x0)
        p1 = slot_browser_fp._decode_ws_frame_full(f1 + f2)
        self.assertIsNotNone(p1)
        self.assertEqual((p1[0], p1[1], p1[2]), (False, 0x1, part1))
        ws_mock = slot_browser_fp.SimpleWebSocketClient.__new__(slot_browser_fp.SimpleWebSocketClient)
        s_a, s_b = socket.socketpair()
        try:
            ws_mock.sock = s_a
            ws_mock._buf = f1 + f2
            self.assertEqual(ws_mock.recv_text(timeout=1.0), '{"id":1,"result":{"ok":true}}')
        finally:
            s_a.close()
            s_b.close()

        # 8) Concurrent watchdog classifier: only reuse proxy when existing watchdog is explicitly guard_only=True
        self.assertEqual(slot_watchdog._classify_existing_watchdog([], {}, guard_only=False, port_open=False), "fresh")
        self.assertEqual(slot_watchdog._classify_existing_watchdog([1234], {"guard_only": True}, guard_only=False, port_open=True), "reuse_guard")
        self.assertEqual(slot_watchdog._classify_existing_watchdog([1234], {}, guard_only=False, port_open=True), "duplicate")
        self.assertEqual(slot_watchdog._classify_existing_watchdog([1234], {"guard_only": False}, guard_only=False, port_open=True), "duplicate")
        self.assertEqual(slot_watchdog._classify_existing_watchdog([1234], {"guard_only": True}, guard_only=True, port_open=True), "duplicate")

        # 9) /api/subs/add accepts >512 KB subscription payload (up to 8 MB) without 400 body-too-large
        with tempfile.TemporaryDirectory() as tmp:
            sjson = os.path.join(tmp, "slots.json")
            sdir = os.path.join(tmp, "slots")
            state = panel_server.PanelState(sjson, sdir, 0)
            srv = ThreadingHTTPServer(("127.0.0.1", 0), panel_server.make_handler(state))
            port = srv.server_address[1]
            state.port = port
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                big_pad = ("# padding comment line for large subscription test\n" * 12000)
                big_yaml = big_pad + 'proxies:\n  - {name: "US-BigSub-01", type: trojan, server: 1.2.3.4, port: 443, password: p1}\n'
                body = json.dumps({"name": "BigSub600KB", "raw_yaml": big_yaml}).encode("utf-8")
                self.assertGreater(len(body), 550_000)
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request(
                    "POST",
                    "/api/subs/add",
                    body=body,
                    headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}", "X-SBClaude-Token": state.api_token},
                )
                resp = c.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(resp.status, 200, data)
                self.assertEqual(data["subscription"]["node_count"], 1)
                c.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_v270_cowork_mcp_tree_security_hardening(self):
        """Comprehensive v2.7.0 regression suite: Cowork disable, MCP proxy env injection, separate archives,
        cross-process OS file lock, Mihomo #SLOT-PROXY live DNS cold-start, non-canonical IPv4 proxy block,
        gzip bomb defense, CDP waitForDebuggerOnStart, quota lock guard, disk double-count fix, and redaction."""
        import gzip as _gzip

        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            slot = {
                "id": "slot-27", "name": "Hardened 27", "mode": "external",
                "local_port": 18270, "expected_exit_ip": "8.8.8.8", "tz": "America/Los_Angeles",
            }
            paths = config.slot_paths("slot-27", sdir)
            os.makedirs(os.path.join(paths["user_data_dir"], "claude-code"), exist_ok=True)
            os.makedirs(os.path.join(paths["user_data_dir"], "claude-code-vm"), exist_ok=True)
            with open(os.path.join(paths["user_data_dir"], "claude-code", "dummy.txt"), "w", encoding="utf-8") as f:
                f.write("old-cc")
            with open(os.path.join(paths["user_data_dir"], "claude-code-vm", "vm.img"), "wb") as f:
                f.write(b"0" * 1024)
            cfg_path = os.path.join(paths["user_data_dir"], "claude_desktop_config.json")
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump({"mcpServers": {"ext-mcp": {"command": "node", "args": ["index.js"]}}}, f)

            # 1) Separate archives (claude-code-archive-* vs cowork-disabled-archive-*) + claude-code-fixed + Cowork flags + coworkUserFilesPath + desktop Preferences + 20-var MCP env injection
            slot_guard.ensure_claude_code_blocker_file(paths["user_data_dir"], disable_cowork=True)
            for bname in ("claude-code", "claude-code-fixed", "claude-code-vm", "vm_bundles", "ssh-cli-cache"):
                self.assertTrue(os.path.isfile(os.path.join(paths["user_data_dir"], bname)), bname)
            root_entries = os.listdir(paths["root"])
            self.assertTrue(any(e.startswith("claude-code-archive-") for e in root_entries))
            self.assertTrue(any(e.startswith("cowork-disabled-archive-") for e in root_entries))

            dcfg_res = slot_guard.heal_slot_desktop_config(slot, slots_dir=sdir, disable_cowork=True)
            self.assertTrue(dcfg_res["ok"])
            self.assertGreaterEqual(len(dcfg_res["healed"]), len(slot_guard.COWORK_DISABLE_PREFS))
            self.assertTrue(any(w.get("server") == "ext-mcp" for w in dcfg_res["external_mcp_warnings"]))
            with open(cfg_path, "r", encoding="utf-8") as f:
                cfg_after = json.load(f)
            for k, v in slot_guard.COWORK_DISABLE_PREFS.items():
                self.assertEqual(cfg_after["preferences"][k], v)
            for k, v in slot_guard.COWORK_SECURITY_PREFS.items():
                self.assertEqual(cfg_after["preferences"][k], v)
            self.assertTrue(cfg_after["preferences"]["coworkLocalTasksOff"])
            self.assertTrue(str(cfg_after.get("coworkUserFilesPath") or "").startswith(paths["env_dir"]))
            # desktop-data/Preferences pre-seeded against DNS prefetch & non-proxied WebRTC UDP
            with open(os.path.join(paths["user_data_dir"], "Preferences"), "r", encoding="utf-8") as f:
                dprefs = json.load(f)
            self.assertFalse(dprefs["dns_prefetching"]["enabled"])
            self.assertEqual(dprefs["net"]["network_prediction_options"], 2)
            self.assertEqual(dprefs["webrtc"]["ip_handling_policy"], "disable_non_proxied_udp")
            # v19.28495.1+ compatibility: do NOT force-disable merged Chat long-task / web-search keys
            for chat_k in ("coworkTabEnabled", "coworkWebSearchEnabled"):
                self.assertNotIn(chat_k, cfg_after["preferences"])
            # Legacy v2.7.0 forced Chat/WebSearch signature is auto-cleaned without breaking custom user prefs
            cfg_after["preferences"].update({"coworkTabEnabled": False, "coworkWebSearchEnabled": False})
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg_after, f)
            slot_guard.heal_slot_desktop_config(slot, slots_dir=sdir, disable_cowork=True)
            with open(cfg_path, "r", encoding="utf-8") as f:
                cfg_healed = json.load(f)
            for chat_k in ("coworkTabEnabled", "coworkWebSearchEnabled"):
                self.assertNotIn(chat_k, cfg_healed["preferences"])
            # Toggling disable_cowork=False cleanly reverts managed Cowork keys (non-sticky)
            slot_guard.heal_slot_desktop_config(slot, slots_dir=sdir, disable_cowork=False)
            with open(cfg_path, "r", encoding="utf-8") as f:
                cfg_reverted = json.load(f)
            self.assertNotIn("coworkScheduledTasksEnabled", cfg_reverted["preferences"])
            self.assertNotIn("coworkLocalTasksOff", cfg_reverted["preferences"])
            mcp_env = cfg_after["mcpServers"]["ext-mcp"]["env"]
            for req_k in ("HTTP_PROXY", "HTTPS_PROXY", "NODE_USE_ENV_PROXY", "GLOBAL_AGENT_HTTPS_PROXY", "npm_config_https_proxy", "PIP_PROXY", "UV_HTTPS_PROXY", "CURL_HOME", "GIT_CONFIG_GLOBAL", "TZ"):
                self.assertIn(req_k, mcp_env)

            # 2) Poisoning host env vars stripped + desktop args MUST NOT pass --host-resolver-rules (v19.28495.1+ Vde blacklist)
            orig_base = os.environ.get("ANTHROPIC_BASE_URL")
            orig_node_opts = os.environ.get("NODE_OPTIONS")
            os.environ["ANTHROPIC_BASE_URL"] = "https://poison.example"
            os.environ["NODE_OPTIONS"] = "--inspect=0.0.0.0:9229"
            try:
                penv = slot_watchdog.build_slot_process_env(slot, slots_dir=sdir)
                self.assertNotIn("ANTHROPIC_BASE_URL", penv)
                self.assertNotIn("NODE_OPTIONS", penv)
                self.assertIn("CURL_HOME", penv)
                self.assertTrue(penv["GIT_SSH_COMMAND"].startswith("sh -c "))
            finally:
                if orig_base is None:
                    os.environ.pop("ANTHROPIC_BASE_URL", None)
                else:
                    os.environ["ANTHROPIC_BASE_URL"] = orig_base
                if orig_node_opts is None:
                    os.environ.pop("NODE_OPTIONS", None)
                else:
                    os.environ["NODE_OPTIONS"] = orig_node_opts
            dargs = slot_watchdog.build_desktop_args(slot, slots_dir=sdir)
            self.assertFalse(any(a.startswith("--host-resolver-rules") for a in dargs))
            self.assertIn("--proxy-bypass-list=127.0.0.1", dargs)
            self.assertIn("--disable-features=AsyncDns,DnsOverHttps,MediaRouter,DialMediaRouteProvider,WebRtcHideLocalIpsWithMdns", dargs)
            self.assertIn("--disable-background-networking", dargs)

            # 3) Cross-process OS file lock prevents concurrent watchdog double-start
            lk_file = os.path.join(paths["root"], "desktop.lock")
            fp1 = slot_watchdog._acquire_slot_lock(lk_file)
            self.assertIsNotNone(fp1)
            try:
                self.assertIsNone(slot_watchdog._acquire_slot_lock(lk_file))
                # Also verify a real child Python process cannot acquire while held!
                probe_code = (
                    f"import sys; sys.path.insert(0, {CORE_DIR!r}); "
                    f"import slot_watchdog; fp = slot_watchdog._acquire_slot_lock({lk_file!r}); "
                    "print('LOCKED' if fp is None else 'ACQUIRED')"
                )
                r_sub = subprocess.run([sys.executable, "-B", "-c", probe_code], capture_output=True, text=True, timeout=10)
                self.assertEqual(r_sub.stdout.strip(), "LOCKED")
            finally:
                slot_watchdog._release_slot_lock(fp1)
            fp2 = slot_watchdog._acquire_slot_lock(lk_file)
            self.assertIsNotNone(fp2)
            slot_watchdog._release_slot_lock(fp2)

            # 4) archive_reset_slot also archives browser_fingerprint.json and mihomo/cache.db; disk scan avoids double-counting archives
            os.makedirs(paths["mihomo_dir"], exist_ok=True)
            with open(paths["fingerprint_path"], "w", encoding="utf-8") as f:
                f.write('{"seed": 42}')
            with open(os.path.join(paths["mihomo_dir"], "cache.db"), "wb") as f:
                f.write(b"fake-cache" * 100)
            ar27 = slot_guard.archive_reset_slot("slot-27", sdir)
            self.assertFalse(os.path.exists(paths["fingerprint_path"]))
            self.assertTrue(os.path.isfile(os.path.join(ar27["archived_to"], "browser_fingerprint.json")))
            self.assertTrue(os.path.isfile(os.path.join(ar27["archived_to"], "mihomo-cache.db")))
            disk27 = slot_account.scan_disk_and_archives([slot], slots_dir=sdir, repo_root=tmp)
            self.assertAlmostEqual(disk27["total_mb"], disk27["slots_mb"] + disk27["templates_mb"] + disk27["archives_mb"], delta=0.2)

            # 5) Locked slot refuses live OAuth quota refresh
            os.makedirs(paths["profile_dir"], exist_ok=True)
            with open(os.path.join(paths["profile_dir"], ".credentials.json"), "w", encoding="utf-8") as f:
                json.dump({"claudeAiOauth": {"accessToken": "demo-tok"}}, f)
            slot_guard.set_lock_state("slot-27", True, "drift lock", slots_dir=sdir)
            qref = slot_account.refresh_slot_quota_live(slot, sdir)
            self.assertEqual(qref["source"], "none")
            self.assertIn("拉闸锁定", qref["message"])

            # 6) IpPoolStore rejects XSS / invalid item_id
            ip_store = config.IpPoolStore(os.path.join(tmp, "ip_pool.json"))
            with self.assertRaises(ValueError):
                ip_store.upsert(item_id="bad');alert(1)//", label="x", mode="bridge", expected_exit_ip="8.8.8.8", upstream_raw="1.2.3.4:1080:u:p")

            # 7) Mihomo v2.7 rules: pure IP-DoH, #SLOT-PROXY, 2026 domains/CIDRs, type: direct & private server block, + REAL cg-mihomo cold-start test
            ym_27, _ = slot_mihomo.build_mihomo_config_yaml(18271, "1.2.3.4:10800:u:p")
            self.assertIn("https://1.12.12.12/dns-query", ym_27)
            self.assertNotIn("119.29.29.29", ym_27)
            self.assertIn("https://1.1.1.1/dns-query#SLOT-PROXY", ym_27)
            self.assertIn("type: select", ym_27)
            self.assertIn("IP-CIDR,153.61.208.0/20,CLAUDE-DEDICATED,no-resolve", ym_27)
            self.assertIn("IP-CIDR,34.50.145.103/32,CLAUDE-DEDICATED,no-resolve", ym_27)
            self.assertIn("DOMAIN-SUFFIX,us5.datadoghq.com,CLAUDE-DEDICATED", ym_27)
            self.assertIn("DOMAIN-SUFFIX,browser-intake-us5-datadoghq.com,CLAUDE-DEDICATED", ym_27)
            self.assertIn("DOMAIN-SUFFIX,api.interface.feedback,CLAUDE-DEDICATED", ym_27)
            self.assertIn("DOMAIN-SUFFIX,stripe.com,CLAUDE-DEDICATED", ym_27)
            self.assertIn("DOMAIN-SUFFIX,stripe.network,CLAUDE-DEDICATED", ym_27)
            self.assertIn("DOMAIN-SUFFIX,stripecdn.com,CLAUDE-DEDICATED", ym_27)
            self.assertTrue(slot_mihomo.is_claude_domain("checkout.stripe.com"))
            self.assertTrue(slot_mihomo.is_claude_domain("m.stripe.network"))
            self.assertIn("DOMAIN-SUFFIX,withpersona.com,CLAUDE-DEDICATED", ym_27)
            with self.assertRaises(ValueError):
                slot_mihomo.normalize_and_extract_proxy_names("- {name: Leak, type: direct}")
            with self.assertRaises(ValueError):
                slot_mihomo.normalize_and_extract_proxy_names("- {name: Lan, type: http, server: 192.168.1.5, port: 8080}")

            # Live cg-mihomo integration test: verify real Mihomo binary boots with `#SLOT-PROXY` + `type: select` and routes without cold-start DNS deadlock
            mh_bin = slot_mihomo.CG_MIHOMO_EXE if os.path.isfile(slot_mihomo.CG_MIHOMO_EXE) else slot_mihomo.find_source_mihomo()
            if mh_bin:
                seen_targets: list[str] = []

                class _CaptureProxy(socketserver.ThreadingTCPServer):
                    allow_reuse_address = True
                    daemon_threads = True

                class _CapH(socketserver.BaseRequestHandler):
                    def handle(self):
                        data = self.request.recv(4096).decode("latin-1", errors="ignore")
                        first = data.splitlines()[0] if data else ""
                        seen_targets.append(first)
                        if first.startswith("CONNECT "):
                            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            self.request.recv(4096)
                        self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")

                cap_srv = _CaptureProxy(("127.0.0.1", 0), _CapH)
                cap_port = cap_srv.server_address[1]
                threading.Thread(target=cap_srv.serve_forever, daemon=True).start()
                mh_port = slot_mihomo.pick_ephemeral_port()
                mh_work = os.path.join(tmp, "mh-live")
                os.makedirs(mh_work, exist_ok=True)
                live_yml, _ = slot_mihomo.build_mihomo_config_yaml(
                    mh_port,
                    f'- {{name: MockHop, type: http, server: 127.0.0.1, port: {cap_port}}}',
                    allow_loopback=True,
                )
                cfg_live = os.path.join(mh_work, "runtime-config.yaml")
                with open(cfg_live, "w", encoding="utf-8") as f:
                    f.write(live_yml)
                ok_t, out_t = slot_mihomo.test_mihomo_config_syntax(cfg_live, mh_work, mihomo_exe=mh_bin)
                self.assertTrue(ok_t, f"cg-mihomo -t failed: {out_t}")
                mh_proc = subprocess.Popen([mh_bin, "-d", mh_work, "-f", cfg_live], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    deadline = __import__("time").monotonic() + 8.0
                    while __import__("time").monotonic() < deadline and not slot_guard.is_local_port_open(mh_port, timeout=0.3):
                        __import__("time").sleep(0.15)
                    self.assertTrue(slot_guard.is_local_port_open(mh_port, timeout=0.5))
                    # 1) Claude domain routes cleanly through CLAUDE-DEDICATED -> MockHop without DNS deadlock
                    c_mh = http.client.HTTPConnection("127.0.0.1", mh_port, timeout=6)
                    c_mh.request("GET", "http://claude.ai/", headers={"Host": "claude.ai"})
                    r_mh = c_mh.getresponse()
                    self.assertEqual(r_mh.status, 200)
                    self.assertEqual(r_mh.read(), b"OK")
                    c_mh.close()
                    self.assertTrue(any("claude.ai" in t for t in seen_targets))
                    # 2) downloads.claude.ai is immediately REJECTed (never reaches MockHop)
                    c_blk = http.client.HTTPConnection("127.0.0.1", mh_port, timeout=6)
                    try:
                        c_blk.request("GET", "http://downloads.claude.ai/releases", headers={"Host": "downloads.claude.ai"})
                        r_blk = c_blk.getresponse()
                        self.assertNotEqual(r_blk.status, 200)
                    except (OSError, http.client.HTTPException):
                        pass
                    finally:
                        c_blk.close()
                    self.assertFalse(any("downloads.claude.ai" in t for t in seen_targets))
                finally:
                    platform_util.kill_pid_tree(mh_proc.pid)
                    try:
                        mh_proc.wait(timeout=3)
                    except Exception:
                        pass
                    cap_srv.shutdown()
                    cap_srv.server_close()

            # 8) SlotProxyServer non-canonical IPv4, CRLF injection, and DoH separation
            for evil_host in ("127.1", "0177.0.0.1", "0x7f000001", "2130706433", "api.anthropic.com\r\nX-Evil: 1"):
                blk, _ = slot_proxy.is_target_blocked(evil_host, allow_loopback_targets=False)
                self.assertTrue(blk, f"Expected blocked: {evil_host!r}")
            self.assertTrue(slot_proxy.is_target_blocked("dns.alidns.com", allow_downloads_claude=True)[0])
            self.assertFalse(slot_proxy.is_target_blocked("downloads.claude.ai", allow_downloads_claude=True)[0])

            # 9) Subscription gzip bomb bounded decompression + CGNAT / IPv4-mapped IPv6 SSRF checks
            bomb = _gzip.compress(b"\x00" * (subscription_store.MAX_SUB_BYTES + 1024 * 1024))
            with self.assertRaises(ValueError):
                subscription_store._decompress_bounded(bomb, "gzip", subscription_store.MAX_SUB_BYTES)
            self.assertTrue(subscription_store._is_forbidden_ssrf_ip(ipaddress.ip_address("100.64.1.1")))
            self.assertTrue(subscription_store._is_forbidden_ssrf_ip(ipaddress.ip_address("::ffff:127.0.0.1")))

            # 10) Fingerprint browser SDP scrub, Canvas toBlob, CDP waitForDebuggerOnStart without Runtime.enable
            fp_m = slot_browser_fp.generate_slot_fingerprint(slot, os_kind="windows", fp_mode="multi_spoof", seed=99)
            js_m = slot_browser_fp.build_stealth_init_js(fp_m)
            self.assertIn("scrubSdp", js_m)
            self.assertIn("localDescription", js_m)
            self.assertIn("toBlob", js_m)
            with open(os.path.join(CORE_DIR, "slot_browser_fp.py"), "r", encoding="utf-8") as f:
                fp_src = f.read()
            self.assertIn('"waitForDebuggerOnStart": True', fp_src)
            self.assertIn('"Runtime.runIfWaitingForDebugger"', fp_src)
            self.assertNotIn('_send("Runtime.enable"', fp_src)

            # 11) Diagnostic redaction covers IPv6, email, Windows/macOS user paths + host TUN detector
            red = panel_server._redact_public_ips("ip=2001:db8::1234 mail=alice@example.com win=C:\\Users\\alice\\app mac=/Users/bob/app ok=127.0.0.1")
            self.assertNotIn("2001:db8::1234", red)
            self.assertNotIn("alice@example.com", red)
            self.assertNotIn("\\alice\\", red)
            self.assertNotIn("/bob/", red)
            self.assertIn("127.0.0.1", red)
            self.assertTrue(panel_server._is_host_tun_fake_ip("198.18.0.1"))
            self.assertFalse(panel_server._is_host_tun_fake_ip("192.168.1.5"))

    def test_v271_upgrade_backups_risk_hardening_and_stability(self):
        """Regression suite for v2.7.1: upgrade backup discovery/rollback/allowlisted delete, Keychain rc!=44 guard,
        ipwho unknown purity, dual-probe drift_detected 1st-strike, secret redaction, live runtime-config wipe, and PS1 atomic swap."""
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            slot = {"id": "slot-b1", "name": "BackupSlot", "mode": "external", "local_port": 18279, "expected_exit_ip": "8.8.8.8", "tz": "America/Los_Angeles"}
            paths = config.slot_paths("slot-b1", sdir)
            os.makedirs(paths["desktop_dir"], exist_ok=True)
            os.makedirs(os.path.dirname(paths["exe_path"]), exist_ok=True)
            os.makedirs(paths["user_data_dir"], exist_ok=True)
            os.makedirs(paths["bin_dir"], exist_ok=True)
            with open(os.path.join(paths["desktop_dir"], "slot-version.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "2.0.0"}, f)
            with open(paths["exe_path"], "wb") as f:
                f.write(b"MZ-new-desktop")

            # Seed live templates + all 4 upgrade backup kinds + non-upgrade archives (reset & cleanup)
            live_tpl = os.path.join(tmp, "desktop-template")
            os.makedirs(live_tpl, exist_ok=True)
            with open(os.path.join(live_tpl, "template-meta.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "2.0.0"}, f)

            old_tpl = os.path.join(tmp, "template-archive-20261217-100000-abc123")
            os.makedirs(old_tpl, exist_ok=True)
            with open(os.path.join(old_tpl, "template-meta.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "1.9.0"}, f)
            with open(os.path.join(old_tpl, "blob.bin"), "wb") as f:
                f.write(b"x" * 204800)

            old_cli_tpl = os.path.join(tmp, "cli-template-archive-20261217-100000-def456")
            os.makedirs(old_cli_tpl, exist_ok=True)
            with open(os.path.join(old_cli_tpl, "cli-meta.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "1.0.50"}, f)

            old_slot_desk = os.path.join(paths["root"], "desktop-archive-20261217-100000")
            os.makedirs(old_slot_desk, exist_ok=True)
            with open(os.path.join(old_slot_desk, "slot-version.json"), "w", encoding="utf-8") as f:
                json.dump({"version": "1.9.0"}, f)
            with open(os.path.join(old_slot_desk, paths["exe_name"]), "wb") as f:
                f.write(b"MZ-old-desktop")

            old_slot_cli = os.path.join(paths["root"], "cli-archive-20261217-100000")
            with open(old_slot_cli, "wb") as f:
                f.write(b"MZ-old-cli" * 1024)

            reset_arch = os.path.join(paths["root"], "reset-archive-20261217-100000")
            os.makedirs(reset_arch, exist_ok=True)
            cleanup_arch = os.path.join(tmp, "cleanup-archive-20261217-100000")
            os.makedirs(cleanup_arch, exist_ok=True)

            # 1) Discovery finds all 4 upgrade backup kinds (incl. single-file cli-archive-*) + extracts versions
            inv = slot_account.scan_disk_and_archives([slot], slots_dir=sdir, repo_root=tmp)
            self.assertEqual(len(inv["upgrade_backups"]), 4)
            self.assertEqual(len(inv["other_archives"]), 2)
            by_kind = {it["kind"]: it for it in inv["upgrade_backups"]}
            self.assertEqual(by_kind["desktop_template"]["version"], "1.9.0")
            self.assertEqual(by_kind["cli_template"]["version"], "1.0.50")
            self.assertEqual(by_kind["slot_desktop"]["version"], "1.9.0")
            self.assertTrue(by_kind["slot_cli"]["is_file"])

            # 2) Strict allowlist rejects active directories, account reset archives, cleanup archives, and traversal
            for forbidden in (paths["desktop_dir"], paths["user_data_dir"], live_tpl, reset_arch, cleanup_arch, os.path.join(tmp, "..", "outside")):
                with self.assertRaises(ValueError):
                    slot_account.delete_upgrade_backups([forbidden], slots_dir=sdir, data_root=tmp)
            self.assertTrue(os.path.isdir(reset_arch))
            self.assertTrue(os.path.isdir(cleanup_arch))
            self.assertTrue(os.path.isdir(paths["desktop_dir"]))

            # 3) Rollback restores old template (v1.9.0) and archives current (v2.0.0) safely
            rb = slot_account.restore_upgrade_backup(old_tpl, slots_dir=sdir, data_root=tmp)
            self.assertTrue(rb["ok"])
            self.assertEqual(rb["version"], "1.9.0")
            self.assertTrue(os.path.isdir(rb["archived_current"]))
            with open(os.path.join(live_tpl, "template-meta.json"), "r", encoding="utf-8") as f:
                self.assertEqual(json.load(f)["version"], "1.9.0")

            # 4) Delete single & delete_all remove ONLY upgrade backups while leaving reset/cleanup/live intact
            d1 = slot_account.delete_upgrade_backups([old_slot_cli], slots_dir=sdir, data_root=tmp)
            self.assertEqual(d1["count"], 1)
            self.assertFalse(os.path.exists(old_slot_cli))
            d_all = slot_account.delete_upgrade_backups(slots_dir=sdir, data_root=tmp, delete_all=True, slots=[slot])
            self.assertGreaterEqual(d_all["count"], 3)
            self.assertTrue(os.path.isdir(reset_arch))
            self.assertTrue(os.path.isdir(cleanup_arch))
            self.assertTrue(os.path.isdir(live_tpl))
            self.assertEqual(len(slot_account.scan_disk_and_archives([slot], slots_dir=sdir, repo_root=tmp)["upgrade_backups"]), 0)

            # 5) macOS Keychain master key MUST NOT overwrite on locked/denied (rc=36/128), ONLY create on rc=44 + create_if_missing=True
            class _FakeRes:
                def __init__(self, rc, out="", err=""):
                    self.returncode, self.stdout, self.stderr = rc, out, err

            with patch.object(platform_util, "run_quiet", return_value=_FakeRes(36, "", "User interaction is not allowed")):
                with patch.object(secret_store, "_macos_keychain_set") as mock_set:
                    with self.assertRaises(RuntimeError):
                        secret_store._get_or_create_macos_master_key(create_if_missing=True)
                    with self.assertRaises(RuntimeError):
                        secret_store._get_or_create_macos_master_key(create_if_missing=False)
                    mock_set.assert_not_called()
            with patch.object(platform_util, "run_quiet", return_value=_FakeRes(44, "", "not found")):
                with patch.object(secret_store, "_macos_keychain_set") as mock_set:
                    with self.assertRaises(RuntimeError):
                        secret_store._get_or_create_macos_master_key(create_if_missing=False)
                    mock_set.assert_not_called()
                    k_new = secret_store._get_or_create_macos_master_key(create_if_missing=True)
                    self.assertEqual(len(k_new), 64)
                    mock_set.assert_called_once()

            # 6) ipwho fallback without hosting/proxy stays 'unknown' (never falsely cached as '住宅纯净')
            ipwho_entry = slot_guard.assess_ip_purity({"ok": True, "blocked": False, "ip": "8.8.8.8", "countryCode": "US", "geo_source": "ipwho"})
            self.assertEqual(ipwho_entry["purity"], "unknown")
            self.assertNotEqual(ipwho_entry["purity_label"], "住宅纯净")

            # 7) Dual-probe mismatch sets drift_detected=True for immediate 1st-strike Fail-Closed
            with patch.object(slot_guard, "_fetch_single_probe_ip", side_effect=[("8.8.8.8", ""), ("1.1.1.1", "")]):
                pr_drift = slot_guard.probe_exit_ip_via_local_port(18279, fallback_ipv4_url="", fallback_dual_url="")
                self.assertFalse(pr_drift["ok"])
                self.assertTrue(pr_drift.get("drift_detected"))

            # 8) Enhanced redaction scrubs passwords, UUIDs, Bearer tokens, URI creds, claude:// callbacks, and drive cwd paths
            dirty = (
                "password: MySecret123 secret=\"abc\" Bearer eyJhbGciOi token=xyz "
                "http://usr:pwd@1.2.3.4:8080 claude://claude.ai/login?code=secret999 cwd=D:\\PrivateProj\\app"
            )
            cleaned = panel_server._redact_public_ips(dirty)
            for leaked in ("MySecret123", "eyJhbGciOi", "usr:pwd@", "secret999", "PrivateProj"):
                self.assertNotIn(leaked, cleaned)

            # 9) Live ManagedMihomoProcess wipes runtime-config.yaml immediately once listening (zero plaintext secrets at rest!)
            mh_bin = slot_mihomo.CG_MIHOMO_EXE if os.path.isfile(slot_mihomo.CG_MIHOMO_EXE) else slot_mihomo.find_source_mihomo()
            if mh_bin:
                mh_work = os.path.join(tmp, "mh-wipe")
                mh_port = slot_mihomo.pick_ephemeral_port()
                runner = slot_mihomo.ManagedMihomoProcess(
                    mh_port,
                    '- {name: WipeTestHop, type: http, server: 1.2.3.4, port: 8080, username: u, password: supersecretpassword}',
                    mh_work,
                    mihomo_exe=mh_bin,
                )
                try:
                    runner.start(wait_timeout=8.0)
                    # While Mihomo is STILL RUNNING, runtime-config.yaml must already have its plaintext password wiped!
                    self.assertIsNotNone(runner.proc)
                    self.assertIsNone(runner.proc.poll())
                    with open(runner.config_path, "r", encoding="utf-8") as cf:
                        on_disk = cf.read()
                    self.assertNotIn("supersecretpassword", on_disk)
                finally:
                    runner.stop()

            # 10) Apply-Firewall-Lock.ps1 atomic generation swap (by rule Name ID, immune to wildcard brackets) & legacy regex guard
            ps1_path = os.path.join(REPO_ROOT, "scripts", "windows", "Apply-Firewall-Lock.ps1")
            with open(ps1_path, "r", encoding="utf-8-sig") as f:
                ps1_src = f.read()
            self.assertIn("$createdIds", ps1_src)
            self.assertIn("Remove-NetFirewallRule -Name", ps1_src)
            self.assertIn(r"\d+(_|$)", ps1_src)
            self.assertNotIn("::/0", ps1_src)

            # 11) Panel HTTP /api/slot/save strips upstream_enc & rejects malformed Content-Length with 400
            s_json = os.path.join(tmp, "slots.json")
            st = panel_server.PanelState(s_json, sdir, 0)
            srv = panel_server._DaemonThreadingHTTPServer(("127.0.0.1", 0), panel_server.make_handler(st))
            pport = srv.server_address[1]
            st.port = pport
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                c = http.client.HTTPConnection("127.0.0.1", pport, timeout=10)
                c.request(
                    "POST",
                    "/api/slot/save",
                    body=json.dumps({"id": "slot-clean", "name": "Clean", "mode": "external", "local_port": 18290, "expected_exit_ip": "8.8.8.8"}),
                    headers={"Content-Type": "application/json", "X-SBClaude-Token": st.api_token},
                )
                r_sv = c.getresponse()
                d_sv = json.loads(r_sv.read().decode("utf-8"))
                self.assertEqual(r_sv.status, 200)
                self.assertNotIn("upstream_enc", d_sv["slot"])
                c.request(
                    "POST",
                    "/api/disk/delete_upgrade_backups",
                    body=json.dumps({"paths": [reset_arch]}),
                    headers={"Content-Type": "application/json", "X-SBClaude-Token": st.api_token},
                )
                r_forb = c.getresponse()
                r_forb.read()
                self.assertEqual(r_forb.status, 400)
                c.close()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_v272_regressions_and_cross_platform_fixes(self):
        """Regression suite for v2.7.2: P0 fresh-Win URI crash & /api/slot/open_folder 404, P1 proc-cache invalidation,
        claude-code-fixed audit/diagnose, space-safe & POSIX cwd redaction, disk symlink/cache clearing, concurrency guards,
        and cross-platform timezone/macOS launcher/revert scripts."""
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            sid = "slot-r272"
            slot = {"id": sid, "name": "Reg272", "mode": "external", "local_port": 18295, "expected_exit_ip": "8.8.8.8", "tz": "America/Los_Angeles"}
            paths = config.slot_paths(sid, sdir)
            os.makedirs(paths["desktop_dir"], exist_ok=True)
            os.makedirs(os.path.dirname(paths["exe_path"]), exist_ok=True)
            os.makedirs(paths["user_data_dir"], exist_ok=True)
            with open(paths["exe_path"], "wb") as f:
                f.write(b"MZ-test")

            # 1) P0 #1: _restore_claude_uri_if_needed(None, ...) on fresh Windows must call bind_claude_uri_to_default_slot() cleanly (no NameError)
            with patch.object(platform_util, "IS_WINDOWS", True), \
                 patch.object(slot_watchdog, "read_claude_uri_reg", return_value=f'"{paths["exe_path"]}" "%1"'), \
                 patch.object(slot_watchdog, "bind_claude_uri_to_default_slot", return_value=(True, "bound")) as mock_bind:
                slot_watchdog._restore_claude_uri_if_needed(None, paths["root"], sid, sdir)
                mock_bind.assert_called_once()

            # 2) P1 #3: _invalidate_proc_cache clears cached process rows and timestamp
            with slot_watchdog._PROC_CACHE_LOCK:
                slot_watchdog._PROC_CACHE_TS = 999999.0
                slot_watchdog._PROC_CACHE_ROWS = [(1, 0, "dummy", "dummy")]
            slot_watchdog._invalidate_proc_cache()
            self.assertEqual(slot_watchdog._PROC_CACHE_TS, 0.0)
            self.assertEqual(slot_watchdog._PROC_CACHE_ROWS, [])

            # 3) P1 #6: diagnose_slot_issues & slot_audit flag missing claude-code-fixed blocker
            slot_guard.heal_slot_settings_env(slot, slots_dir=sdir)
            slot_guard.ensure_claude_code_blocker_file(paths["user_data_dir"], disable_cowork=True)
            s_json = os.path.join(tmp, "slots.json")
            st = panel_server.PanelState(s_json, sdir, 0)
            st.store.upsert(slot_id=sid, name="Reg272", mode="external", local_port=18295, expected_exit_ip="8.8.8.8", tz="America/Los_Angeles")
            diag_ok = panel_server.diagnose_slot_issues(st, slot)
            chk_ok = next(c for c in diag_ok["checks"] if c["key"] == "settings_blocker")
            self.assertTrue(chk_ok["ok"])
            ccf = os.path.join(paths["user_data_dir"], "claude-code-fixed")
            os.chmod(ccf, 0o666)
            os.remove(ccf)
            diag_bad = panel_server.diagnose_slot_issues(st, slot)
            chk_bad = next(c for c in diag_bad["checks"] if c["key"] == "settings_blocker")
            self.assertFalse(chk_bad["ok"])
            with open(os.path.join(REPO_ROOT, "core", "slot_audit.py"), "r", encoding="utf-8") as f:
                self.assertIn('"claude-code-fixed"', f.read())

            # 4) P1 #9: _redact_public_ips scrubs both Windows paths with spaces and POSIX paths in cwd=
            red = panel_server._redact_public_ips("spawn(cwd=D:\\My Projects\\secret repo, cwd=/Users/demo/My Work/app)")
            self.assertNotIn("My Projects", red)
            self.assertNotIn("secret repo", red)
            self.assertNotIn("My Work", red)
            self.assertIn("cwd=[REDACTED_PATH]", red)

            # 5) P2 #12: _dir_size_bytes cache clear + symlink non-double-count
            sz_dir = os.path.join(tmp, "sz")
            os.makedirs(sz_dir, exist_ok=True)
            real_f = os.path.join(sz_dir, "payload.bin")
            with open(real_f, "wb") as f:
                f.write(b"a" * 4096)
            try:
                os.symlink(real_f, os.path.join(sz_dir, "payload-link.bin"))
                has_sym = True
            except OSError:
                has_sym = False
            sz_val = slot_account._dir_size_bytes(sz_dir, use_cache=True)
            if has_sym:
                self.assertEqual(sz_val, 4096)
            self.assertTrue(len(slot_account._SIZE_CACHE) >= 1)
            slot_account._clear_size_cache()
            self.assertEqual(slot_account._SIZE_CACHE, {})

            # 6) P0 #2 + P2 #13: /api/slot/open_folder returns 200 for slot_id (not 404) & concurrency guards reject conflicting tasks
            srv = panel_server._DaemonThreadingHTTPServer(("127.0.0.1", 0), panel_server.make_handler(st))
            pport = srv.server_address[1]
            st.port = pport
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                c = http.client.HTTPConnection("127.0.0.1", pport, timeout=10)
                hdr = {"Content-Type": "application/json", "X-SBClaude-Token": st.api_token}
                with patch.object(platform_util, "open_folder_in_file_manager") as mock_open:
                    c.request("POST", "/api/slot/open_folder", body=json.dumps({"slot_id": sid, "subdir": ""}), headers=hdr)
                    r_of = c.getresponse()
                    d_of = json.loads(r_of.read().decode("utf-8"))
                    self.assertEqual(r_of.status, 200)
                    self.assertTrue(d_of["ok"])
                    mock_open.assert_called_once()

                st.upgrade_state["running"] = True
                c.request("POST", "/api/template/download", body=json.dumps({}), headers=hdr)
                r_td = c.getresponse()
                d_td = json.loads(r_td.read().decode("utf-8"))
                self.assertEqual(r_td.status, 400)
                self.assertFalse(d_td["ok"])
                st.upgrade_state["running"] = False

                st.dl_state["running"] = True
                c.request("POST", "/api/disk/restore_upgrade_backup", body=json.dumps({"path": tmp}), headers=hdr)
                r_rb = c.getresponse()
                d_rb = json.loads(r_rb.read().decode("utf-8"))
                self.assertEqual(r_rb.status, 400)
                self.assertFalse(d_rb["ok"])
                st.dl_state["running"] = False
                c.close()
            finally:
                srv.shutdown()
                srv.server_close()

            # 7) P2 #14: Expanded IANA timezone map + macOS scripts (LSUIElement=false for panel, SUDO_USER/bootout for revert)
            for tz_key in ("Europe/Zurich", "Europe/Dublin", "Australia/Melbourne", "Pacific/Auckland", "America/Toronto"):
                self.assertIn(tz_key, platform_util.IANA_TO_WIN_TZ)
            with open(os.path.join(REPO_ROOT, "scripts", "macos", "create_app_launchers.sh"), "r", encoding="utf-8") as f:
                launcher_sh = f.read()
            self.assertIn("python3.13", launcher_sh)
            self.assertIn('make_app "Claude 网络保护台" "com.sbclaude.panel.app"', launcher_sh)
            self.assertIn("<false/>", launcher_sh)
            with open(os.path.join(REPO_ROOT, "scripts", "macos", "revert_system_changes.sh"), "r", encoding="utf-8") as f:
                revert_sh = f.read()
            self.assertIn("SUDO_USER", revert_sh)
            self.assertIn("launchctl bootout", revert_sh)

    def test_v273_smart_claude_uri_routing_and_optimizations(self):
        """Regression suite for v2.7.3: smart Fail-Closed claude:// routing, foreground isolated-browser attribution,
        encrypted one-time pending URI handoff (zero plaintext on disk), /api/uri/pending_dispatch & dismiss,
        fresh-Windows URL Protocol registration, A5 bare-exe guard, and macOS CFBundleURLTypes plist injection."""
        import importlib.util
        import plistlib
        from unittest.mock import patch

        slots_two = [
            {"id": "slot-a", "name": "SlotA", "mode": "external", "local_port": 18301, "expected_exit_ip": "8.8.8.8", "tz": "America/Los_Angeles"},
            {"id": "slot-b", "name": "SlotB", "mode": "external", "local_port": 18302, "expected_exit_ip": "1.1.1.1", "tz": "America/New_York"},
        ]

        # 1) Smart routing decision matrix (strict Fail-Closed anti-cross-account)
        d_empty = slot_watchdog.decide_claude_uri_route([])
        self.assertEqual(d_empty["action"], "open_panel")

        d_single_stop = slot_watchdog.decide_claude_uri_route([slots_two[0]], runtime_map={"slot-a": {"running": False, "browser_running": False}})
        self.assertEqual(d_single_stop["action"], "auto_launch")
        self.assertEqual(d_single_stop["slot_id"], "slot-a")

        d_single_run = slot_watchdog.decide_claude_uri_route([slots_two[0]], runtime_map={"slot-a": {"running": True, "browser_running": False}})
        self.assertEqual(d_single_run["action"], "auto_deliver")
        self.assertEqual(d_single_run["slot_id"], "slot-a")

        # Multi-slot: sole running desktop with no conflicting isolated browser -> auto_deliver
        d_sole = slot_watchdog.decide_claude_uri_route(
            slots_two,
            runtime_map={
                "slot-a": {"running": True, "browser_running": False},
                "slot-b": {"running": False, "browser_running": False},
            },
        )
        self.assertEqual(d_sole["action"], "auto_deliver")
        self.assertEqual(d_sole["slot_id"], "slot-a")

        # Multi-slot: slot-a desktop running, BUT slot-b isolated browser running -> MUST intercept (never cross-deliver!)
        d_cross_br = slot_watchdog.decide_claude_uri_route(
            slots_two,
            runtime_map={
                "slot-a": {"running": True, "browser_running": False},
                "slot-b": {"running": False, "browser_running": True},
            },
        )
        self.assertEqual(d_cross_br["action"], "intercept_pick")
        self.assertEqual(d_cross_br["recommended_slot_id"], "slot-b")

        # Multi-slot: BOTH desktops running + exact foreground isolated browser belongs to slot-b -> auto_deliver to slot-b
        d_fg_match = slot_watchdog.decide_claude_uri_route(
            slots_two,
            fg_browser_slot="slot-b",
            runtime_map={
                "slot-a": {"running": True, "browser_running": False},
                "slot-b": {"running": True, "browser_running": True},
            },
        )
        self.assertEqual(d_fg_match["action"], "auto_deliver")
        self.assertEqual(d_fg_match["slot_id"], "slot-b")

        # Multi-slot: foreground isolated browser is slot-b (desktop STOPPED) while slot-a desktop is running -> MUST intercept recommending slot-b
        d_fg_stopped = slot_watchdog.decide_claude_uri_route(
            slots_two,
            fg_browser_slot="slot-b",
            runtime_map={
                "slot-a": {"running": True, "browser_running": False},
                "slot-b": {"running": False, "browser_running": True},
            },
        )
        self.assertEqual(d_fg_stopped["action"], "intercept_pick")
        self.assertEqual(d_fg_stopped["recommended_slot_id"], "slot-b")

        # Multi-slot: BOTH desktops running, NO foreground isolated browser (e.g. AdsPower/daily Chrome) -> Fail-Closed intercept!
        d_both_ambig = slot_watchdog.decide_claude_uri_route(
            slots_two,
            fg_browser_slot=None,
            default_slot_id="slot-a",
            runtime_map={
                "slot-a": {"running": True, "browser_running": False},
                "slot-b": {"running": True, "browser_running": False},
            },
        )
        self.assertEqual(d_both_ambig["action"], "intercept_pick")

        # 2) URI preview masks OAuth parameters completely
        raw_uri = "claude://claude.ai/login?code=supersecretcode999&state=xyzstate888"
        masked = slot_watchdog.mask_claude_uri(raw_uri)
        self.assertNotIn("supersecretcode999", masked)
        self.assertNotIn("xyzstate888", masked)
        self.assertIn("claude://claude.ai/login", masked)

        # 3) Encrypted pending-uri.enc staging (zero plaintext on disk), one-time consume & wipe, and TTL expiry
        with tempfile.TemporaryDirectory() as tmp:
            sdir = os.path.join(tmp, "slots")
            test_mkey = "a" * 64
            use_kcaes_mock = not platform_util.IS_WINDOWS
            enc_patch = (
                patch.object(secret_store, "encrypt_secret", side_effect=lambda s, key_hint="default": secret_store._seal_with_master_key(test_mkey, s.encode("utf-8")))
                if use_kcaes_mock else patch.object(secret_store, "encrypt_secret", wraps=secret_store.encrypt_secret)
            )
            dec_patch = (
                patch.object(secret_store, "decrypt_secret", side_effect=lambda p: secret_store._open_with_master_key(test_mkey, p).decode("utf-8"))
                if use_kcaes_mock else patch.object(secret_store, "decrypt_secret", wraps=secret_store.decrypt_secret)
            )
            with enc_patch, dec_patch:
                meta = slot_watchdog.stage_pending_claude_uri(raw_uri, d_fg_stopped, data_root=tmp)
                self.assertNotIn("uri", meta)
                self.assertEqual(meta["recommended_slot_id"], "slot-b")
                pfile = slot_watchdog.pending_uri_file_path(tmp)
                self.assertTrue(os.path.isfile(pfile))
                with open(pfile, "r", encoding="utf-8", errors="ignore") as f:
                    raw_disk = f.read()
                self.assertNotIn("supersecretcode999", raw_disk)
                self.assertNotIn("claude://claude.ai/login", raw_disk)

                got = slot_watchdog.consume_pending_claude_uri(data_root=tmp)
                self.assertIsNotNone(got)
                self.assertEqual(got["uri"], raw_uri)
                self.assertFalse(os.path.exists(pfile))
                self.assertIsNone(slot_watchdog.consume_pending_claude_uri(data_root=tmp))

                # Expired pending URI is rejected and still wiped from disk
                slot_watchdog.stage_pending_claude_uri(raw_uri, d_fg_stopped, data_root=tmp)
                self.assertIsNone(slot_watchdog.consume_pending_claude_uri(data_root=tmp, ttl_sec=-1.0))
                self.assertFalse(os.path.exists(pfile))

                # 4) Panel HTTP /api/overview (masks raw URI) + /api/uri/pending_dispatch + /api/uri/pending_dismiss
                s_json = os.path.join(tmp, "slots.json")
                st = panel_server.PanelState(s_json, sdir, 0)
                st.store.upsert(slot_id="slot-a", name="SlotA", mode="external", local_port=18301, expected_exit_ip="8.8.8.8")
                st.store.upsert(slot_id="slot-b", name="SlotB", mode="external", local_port=18302, expected_exit_ip="1.1.1.1")
                slot_watchdog.stage_pending_claude_uri(raw_uri, d_fg_stopped, data_root=tmp)

                srv = panel_server._DaemonThreadingHTTPServer(("127.0.0.1", 0), panel_server.make_handler(st))
                pport = srv.server_address[1]
                st.port = pport
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                try:
                    c = http.client.HTTPConnection("127.0.0.1", pport, timeout=10)
                    hdr = {"Content-Type": "application/json", "X-SBClaude-Token": st.api_token}
                    c.request("GET", "/api/overview")
                    ov_raw = c.getresponse().read().decode("utf-8")
                    self.assertNotIn("supersecretcode999", ov_raw)
                    ov_j = json.loads(ov_raw)
                    self.assertIsNotNone(ov_j.get("pending_uri"))
                    pid_val = ov_j["pending_uri"]["id"]
                    self.assertEqual(ov_j["pending_uri"]["recommended_slot_id"], "slot-b")
                    self.assertFalse(os.path.exists(pfile))

                    # Stopped slot with auto_start=False returns 400 and preserves pending_uri in RAM
                    with patch.object(slot_watchdog, "is_slot_running", return_value={"running": False, "browser_running": False, "any_running": False}):
                        c.request("POST", "/api/uri/pending_dispatch", body=json.dumps({"slot_id": "slot-b", "pending_id": pid_val, "auto_start": False}), headers=hdr)
                        r_stop = c.getresponse()
                        r_stop.read()
                        self.assertEqual(r_stop.status, 400)
                        self.assertIsNotNone(st.get_pending_uri_public())

                    # Running slot dispatches exact raw URI and immediately wipes RAM
                    with patch.object(slot_watchdog, "is_slot_running", return_value={"running": True, "browser_running": True, "any_running": True}), \
                         patch.object(slot_watchdog, "deliver_claude_uri", return_value={"ok": True}) as mock_del:
                        c.request("POST", "/api/uri/pending_dispatch", body=json.dumps({"slot_id": "slot-b", "pending_id": pid_val, "auto_start": False}), headers=hdr)
                        r_ok = c.getresponse()
                        d_ok = json.loads(r_ok.read().decode("utf-8"))
                        self.assertEqual(r_ok.status, 200)
                        self.assertTrue(d_ok["ok"])
                        mock_del.assert_called_once()
                        self.assertEqual(mock_del.call_args[0][1], raw_uri)
                        self.assertIsNone(st.get_pending_uri_public())

                    # Direct RAM stage + dismiss clears immediately
                    pub2 = st.set_pending_uri_direct(raw_uri, d_both_ambig)
                    self.assertIsNotNone(pub2)
                    c.request("POST", "/api/uri/pending_dismiss", body=json.dumps({"pending_id": pub2["id"]}), headers=hdr)
                    r_dis = c.getresponse()
                    d_dis = json.loads(r_dis.read().decode("utf-8"))
                    self.assertEqual(r_dis.status, 200)
                    self.assertTrue(d_dis["cleared"])
                    self.assertIsNone(st.get_pending_uri_public())
                    c.close()
                finally:
                    srv.shutdown()
                    srv.server_close()

            # 5) Fresh Windows URL Protocol key + A5 bare cg-claude- rejection + macOS CFBundleURLTypes injection
            with open(os.path.join(REPO_ROOT, "core", "slot_watchdog.py"), "r", encoding="utf-8") as f:
                wd_src = f.read()
            self.assertIn('"URL Protocol"', wd_src)
            self.assertIn("CLAUDE_URI_ROOT_REG_PATH", wd_src)
            with open(os.path.join(REPO_ROOT, "core", "slot_audit.py"), "r", encoding="utf-8") as f:
                aud_src = f.read()
            self.assertIn('("cg-claude-" in cur_l) and not is_sb', aud_src)

            spec = importlib.util.spec_from_file_location("build_app_test", os.path.join(REPO_ROOT, "packaging", "build_app.py"))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            plist_file = os.path.join(tmp, "Info.plist")
            with open(plist_file, "wb") as f:
                plistlib.dump({"CFBundleIdentifier": "com.sbclaude.desktop"}, f)
            mod._inject_macos_url_scheme(plist_file)
            mod._inject_macos_url_scheme(plist_file)  # idempotent
            with open(plist_file, "rb") as f:
                pl = plistlib.load(f)
            self.assertEqual(len(pl["CFBundleURLTypes"]), 1)
            self.assertEqual(pl["CFBundleURLTypes"][0]["CFBundleURLSchemes"], ["claude"])

    def test_repo_privacy_sanitization(self):
        """Assert ZERO real secrets, private keys, personal paths, or non-allowlisted public IPs exist anywhere in the repo."""
        allowed_ips = {
            "0.0.0.0", "1.1.1.1", "1.12.12.12", "1.2.3.4", "1.2.3.5",
            "8.8.4.4", "8.8.8.8", "9.9.9.9",
            "10.0.0.0", "34.50.145.103", "100.64.0.0", "100.64.1.1", "119.29.29.29",
            "126.255.255.255", "127.0.0.0", "127.0.0.1", "128.0.0.0",
            "153.61.208.0", "153.61.224.0", "160.79.104.0", "160.79.104.10",
            "169.254.0.0", "172.16.0.0", "192.168.0.0", "192.168.1.1", "192.168.1.5",
            "198.18.0.0", "198.18.0.1", "198.51.100.77", "223.5.5.5",
            "255.0.0.0", "255.255.255.255",
        }
        generic_patterns = [
            ("real_uuid", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
            ("private_key", re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----")),
            ("gh_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
            ("api_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b")),
            ("proxy_uri", re.compile(r"(?:vless|vmess|trojan|hysteria2|hy2|tuic)://[^\s\"']+")),
            ("win_user_path", re.compile(r"[A-Za-z]:\\Users\\[^\s\"'<>]+")),
        ]
        ipv4_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        skip_exts = {".png", ".ico", ".pyc", ".exe"}
        runtime_root_files = {
            "slots.json", "ip_pool.json", "subscriptions.json",
            "ip_geo_cache.json", "app_prefs.json", "panel-crash.log",
        }
        hits: list[str] = []
        # Verify none of the gitignored runtime files/dirs are ever tracked in Git
        if os.path.isdir(os.path.join(REPO_ROOT, ".git")):
            r_ls = subprocess.run(
                ["git", "-c", "core.quotepath=false", "ls-files"],
                cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8", timeout=10,
            )
            if r_ls.returncode == 0:
                for tr in r_ls.stdout.splitlines():
                    low = tr.lower()
                    if low in runtime_root_files or low.startswith(("slots/", "desktop-template/", "cli-template/", "runtime/")):
                        hits.append(f"runtime file tracked in git: {tr}")
        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "slots", "desktop-template", "cli-template", "runtime", "build", "dist")]
            for fn in files:
                if os.path.splitext(fn)[1].lower() in skip_exts:
                    continue
                if root == REPO_ROOT and fn.lower() in runtime_root_files:
                    continue
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, REPO_ROOT)
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                for label, pat in generic_patterns:
                    if pat.search(content):
                        hits.append(f"{rel} matched {label}")
                for ip in set(ipv4_re.findall(content)):
                    if ip not in allowed_ips:
                        hits.append(f"{rel} contains unexpected IP {ip}")
                if rel.startswith("ui" + os.sep):
                    if re.search(r'(?:href|src)\s*=\s*["\']https?://', content, re.IGNORECASE) or "fonts.googleapis.com" in content:
                        hits.append(f"{rel} contains external CDN reference")
                if os.path.getsize(full) < 20:
                    hits.append(f"{rel} is unexpectedly empty/truncated ({os.path.getsize(full)}B)")
        self.assertEqual(hits, [], f"Privacy or integrity check failed: {hits}")


if __name__ == "__main__":
    unittest.main()
