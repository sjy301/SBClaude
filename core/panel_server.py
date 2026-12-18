"""SBClaude v2.0 standalone local web protection workbench & API server (127.0.0.1:18865).

Cross-platform (Windows + macOS), zero external dependencies, single-instance
app-window launch, 6-dim Fail-Closed gate, 11-item deep leak audit, live Claude/domain
route-hit telemetry, local account & quota viewer, encrypted static IP pool & Clash
subscription relay manager, white-box safe archive cleaner, and offline workbench UI.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

if sys.version_info < (3, 10):
    _msg = f"SBClaude 需要 Python 3.10+（当前 {sys.version.split()[0]}），请从 https://www.python.org/downloads/ 升级后重试。"
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, _msg, "SBClaude Python 版本过低", 0x10)
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            subprocess.run(["osascript", "-e", 'on run argv\ndisplay alert "SBClaude Python 版本过低" message (item 1 of argv) as critical\nend run', "--", _msg], timeout=8)
        except Exception:
            pass
    sys.stderr.write(_msg + "\n")
    sys.exit(1)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import env_cleaner
import platform_util
import slot_account
import slot_audit
import slot_browser_fp
import slot_guard
import slot_mihomo
import slot_watchdog
import subscription_store
import template_downloader


class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class PanelState:
    def __init__(self, slots_json: str, slots_dir: str, port: int):
        self.slots_json = slots_json
        self.slots_dir = slots_dir
        base_dir = os.path.dirname(os.path.abspath(slots_json))
        self.base_dir = base_dir
        self.prefs_json = os.path.join(base_dir, "app_prefs.json")
        self.port = int(port)
        self.store = config.SlotStore(slots_json)
        self.ip_pool = config.IpPoolStore(os.path.join(base_dir, "ip_pool.json"))
        self.sub_store = subscription_store.SubscriptionStore(os.path.join(base_dir, "subscriptions.json"))
        self.lock = threading.Lock()
        self._slot_op_locks: dict[str, threading.RLock] = {}
        self.api_token = secrets.token_hex(24)
        self.starting_slots: dict[str, float] = {}
        self.last_gates: dict[str, dict] = {}
        self.last_audits: dict[str, dict] = {}
        self.last_purities: dict[str, dict] = {}
        self.verified_sub_direct: dict[tuple[str, str], dict] = {}
        self.fw_cache: dict[str, tuple[float, dict]] = {}
        self.fw_ttl = 20.0
        self.env_cache: tuple[float, dict] = (0.0, {})
        self.dl_state: dict = {"running": False, "stage": "idle", "message": "", "percent": 0, "version": "", "ok": None}
        self.cli_dl_state: dict = {"running": False, "stage": "idle", "message": "", "percent": 0, "version": "", "ok": None}
        self.upgrade_state: dict = {"running": False, "stage": "idle", "message": "", "percent": 0, "ok": None}
        self.last_running_slots_count: int = 0
        self.pending_uri: dict | None = None
        self.stop_bg = threading.Event()

    def set_pending_uri_direct(self, uri: str, decision: dict) -> dict:
        """Stage an intercepted `claude://` callback strictly in RAM (180s TTL, zero plaintext on disk)."""
        clean_uri = slot_watchdog.validate_claude_uri(uri)
        rec = {
            "id": secrets.token_hex(8),
            "uri": clean_uri,
            "uri_preview": slot_watchdog.mask_claude_uri(clean_uri),
            "created_at": time.time(),
            "ttl_sec": int(slot_watchdog.PENDING_URI_TTL_SEC),
            "recommended_slot_id": str(decision.get("recommended_slot_id") or ""),
            "recommended_reason": str(decision.get("recommended_reason") or ""),
            "reason": str(decision.get("reason") or ""),
            "running_slots": list(decision.get("running_slots") or []),
            "browser_slots": list(decision.get("browser_slots") or []),
        }
        with self.lock:
            self.pending_uri = rec
        return self._public_pending_uri_dict(rec)

    def _public_pending_uri_dict(self, rec: dict | None) -> dict | None:
        if not isinstance(rec, dict):
            return None
        ttl = float(rec.get("ttl_sec") or slot_watchdog.PENDING_URI_TTL_SEC)
        rem = int(max(0.0, ttl - (time.time() - float(rec.get("created_at") or 0.0))))
        if rem <= 0:
            return None
        # Strictly NEVER expose raw `uri` / OAuth code in overview JSON
        return {
            "id": str(rec.get("id") or ""),
            "uri_preview": str(rec.get("uri_preview") or "claude://[已脱敏]"),
            "expires_in_sec": rem,
            "recommended_slot_id": str(rec.get("recommended_slot_id") or ""),
            "recommended_reason": str(rec.get("recommended_reason") or ""),
            "reason": str(rec.get("reason") or ""),
            "running_slots": list(rec.get("running_slots") or []),
            "browser_slots": list(rec.get("browser_slots") or []),
        }

    def get_pending_uri_public(self) -> dict | None:
        """Ingest any staged encrypted `pending-uri.enc` (immediately wiping disk file) and return masked metadata."""
        staged = slot_watchdog.consume_pending_claude_uri(data_root=self.base_dir)
        with self.lock:
            if staged is not None:
                self.pending_uri = staged
            pub = self._public_pending_uri_dict(self.pending_uri)
            if pub is None:
                self.pending_uri = None
            return pub

    def pop_pending_uri(self, expected_id: str = "") -> dict | None:
        staged = slot_watchdog.consume_pending_claude_uri(data_root=self.base_dir)
        with self.lock:
            if staged is not None:
                self.pending_uri = staged
            rec = self.pending_uri
            if not isinstance(rec, dict):
                return None
            if expected_id and str(rec.get("id") or "") != expected_id:
                return None
            ttl = float(rec.get("ttl_sec") or slot_watchdog.PENDING_URI_TTL_SEC)
            if (time.time() - float(rec.get("created_at") or 0.0)) > ttl:
                self.pending_uri = None
                return None
            self.pending_uri = None
            return dict(rec)

    def restore_pending_uri_if_valid(self, rec: dict | None) -> None:
        if not isinstance(rec, dict):
            return
        ttl = float(rec.get("ttl_sec") or slot_watchdog.PENDING_URI_TTL_SEC)
        if (time.time() - float(rec.get("created_at") or 0.0)) < ttl:
            with self.lock:
                if self.pending_uri is None:
                    self.pending_uri = rec

    def dismiss_pending_uri(self, expected_id: str = "") -> bool:
        slot_watchdog.consume_pending_claude_uri(data_root=self.base_dir)
        with self.lock:
            if not isinstance(self.pending_uri, dict):
                return False
            if expected_id and str(self.pending_uri.get("id") or "") != expected_id:
                return False
            self.pending_uri = None
            return True

    def is_strict_mode(self) -> bool:
        return bool(config.load_prefs(self.prefs_json).get("strict_mode"))

    def is_disable_cowork(self) -> bool:
        return slot_guard.is_disable_cowork_enabled(self.prefs_json)

    def get_slot_probe_lock(self, slot_id: str) -> threading.RLock:
        with self.lock:
            lk = self._slot_op_locks.get(slot_id)
            if lk is None:
                lk = threading.RLock()
                self._slot_op_locks[slot_id] = lk
            return lk

    def get_slot_start_lock(self, slot_id: str) -> threading.RLock:
        # Share the same per-slot reentrant lock so Start / Check / Audit / Browser / CLI / Route-Probe never collide on local_port
        return self.get_slot_probe_lock(slot_id)

    def invalidate_slot_gate(self, slot_id: str | None = None) -> None:
        with self.lock:
            if slot_id:
                self.last_gates.pop(slot_id, None)
            else:
                self.last_gates.clear()

    def record_sub_direct_probe(self, sub_id: str, relay_name: str, ip: str, allow_release: bool) -> None:
        key = (str(sub_id or "").strip(), str(relay_name or "").strip())
        if not key[0] or not key[1]:
            return
        with self.lock:
            self.verified_sub_direct[key] = {
                "ip": str(ip or "").strip(),
                "allow_release": bool(allow_release),
                "ts": time.monotonic(),
            }

    def verify_sub_direct_probe(self, sub_id: str, relay_name: str, expected_exit_ip: str, ttl: float = 600.0) -> None:
        key = (str(sub_id or "").strip(), str(relay_name or "").strip())
        with self.lock:
            rec = self.verified_sub_direct.get(key)
        if not rec or (time.monotonic() - float(rec.get("ts", 0))) > ttl:
            raise ValueError("请先点击「检测节点风险并锁定出口 IP」完成最新实测后再保存（检测结果 10 分钟内有效）")
        if not rec.get("allow_release"):
            raise ValueError("该机场节点未通过安全检测（受限地区或归属地核验失败），Fail-Closed 禁止放行")
        if str(rec.get("ip") or "") != str(expected_exit_ip or "").strip():
            raise ValueError(f"锁定的出口 IP ({expected_exit_ip}) 与服务端实测节点出口 ({rec.get('ip')}) 不一致，请重新检测")

    def invalidate_fw_cache(self, slot_id: str | None = None) -> None:
        with self.lock:
            if slot_id:
                self.fw_cache.pop(slot_id, None)
            else:
                self.fw_cache.clear()

    def get_fw_cached(self, slot_id: str, port: int) -> dict:
        now = time.monotonic()
        with self.lock:
            hit = self.fw_cache.get(slot_id)
            if hit and (now - hit[0]) < self.fw_ttl:
                return dict(hit[1])
        fw = slot_guard.check_slot_firewall(slot_id, port, self.slots_dir)
        with self.lock:
            self.fw_cache[slot_id] = (time.monotonic(), fw)
        return dict(fw)

    def get_env_quick_cached(self) -> dict:
        now = time.monotonic()
        with self.lock:
            if self.env_cache[1] and (now - self.env_cache[0]) < 30.0:
                return dict(self.env_cache[1])
        res = {
            "residue": env_cleaner.scan_legacy_residue(check_system=False),
            "os_tz": platform_util.get_os_timezone_and_region(),
        }
        with self.lock:
            self.env_cache = (time.monotonic(), res)
        return dict(res)


def _read_tail_logs(slot_id: str, slots_dir: str, max_lines: int = 80) -> list[str]:
    p = config.slot_paths(slot_id, slots_dir)["log_path"]
    if not os.path.isfile(p):
        return []
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        return lines[-max_lines:]
    except OSError:
        return []


_FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")


def _is_host_tun_fake_ip(ip_str: str) -> bool:
    s = str(ip_str or "").strip()
    if not s:
        return False
    try:
        return ipaddress.IPv4Address(s) in _FAKE_IP_NET
    except ValueError:
        return False


def _scan_slot_external_mcp_warnings(slot_id: str, slots_dir: str) -> list[str]:
    """Read-only check for MCP servers configured to execute global binaries outside slots/<id>/."""
    paths = config.slot_paths(slot_id, slots_dir)
    cfg_path = os.path.join(paths["user_data_dir"], "claude_desktop_config.json")
    if not os.path.isfile(cfg_path):
        return []
    try:
        with open(cfg_path, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
    except Exception:
        return []
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return []
    slot_root_norm = os.path.normcase(os.path.abspath(paths["root"]))
    warns: list[str] = []
    for name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        cmd = str(srv.get("command") or "").strip()
        if not cmd:
            continue
        resolved = cmd if os.path.isabs(cmd) else (cmd)
        in_slot = os.path.isabs(resolved) and os.path.normcase(os.path.abspath(resolved)).startswith(slot_root_norm + os.sep)
        if not in_slot:
            warns.append(f"{name} ({os.path.basename(cmd)})")
    return warns


def _read_slot_desktop_version(slot_id: str, slots_dir: str) -> str:
    p = os.path.join(config.slot_paths(slot_id, slots_dir)["desktop_dir"], "slot-version.json")
    if not os.path.isfile(p):
        return ""
    try:
        with open(p, "r", encoding="utf-8") as f:
            d = json.load(f)
        return str(d.get("version") or "") if isinstance(d, dict) else ""
    except Exception:
        return ""


def _inspect_slot_overview(state: PanelState, slot: dict, default_slot_id: str, os_tz: dict) -> dict:
    sid = slot["id"]
    port = int(slot["local_port"])
    paths = config.slot_paths(sid, state.slots_dir)
    rt = slot_watchdog.is_slot_running(sid, state.slots_dir)
    port_alive = slot_guard.is_local_port_open(port, timeout=0.35)
    fw = state.get_fw_cached(sid, port)
    lk = slot_guard.get_lock_state(sid, state.slots_dir)
    login = slot_guard.detect_slot_logged_in(sid, state.slots_dir)
    geo = slot_guard.get_cached_geo(slot["expected_exit_ip"])
    tz_cmp = platform_util.compare_os_tz_with_exit_geo(os_tz, geo)
    cnt_48h = slot_guard.get_exit_history_48h_count(sid, state.slots_dir)
    account_info = slot_account.read_slot_account_info(slot, state.slots_dir)
    fp_info = slot_browser_fp.ensure_slot_fingerprint(slot, state.slots_dir, geo=geo)
    ext_mcp_warns = _scan_slot_external_mcp_warnings(sid, state.slots_dir)
    with state.lock:
        last_gate = state.last_gates.get(sid)
        last_audit = state.last_audits.get(sid)
        last_purity = state.last_purities.get(sid)
        starting_ts = state.starting_slots.get(sid, 0.0)
    is_starting = bool((not rt["running"]) and starting_ts and (time.monotonic() - starting_ts) < 20.0)
    return {
        "id": sid,
        "name": slot["name"],
        "mode": slot.get("mode", "mihomo"),
        "route_style": slot.get("route_style", "self_hosted"),
        "local_port": port,
        "expected_exit_ip": slot["expected_exit_ip"],
        "upstream_display": slot.get("upstream_display", ""),
        "tz": slot.get("tz", "America/Los_Angeles"),
        "lang": slot.get("lang", "en-US"),
        "account_email": slot.get("account_email", ""),
        "expire_at": slot.get("expire_at", ""),
        "account": account_info,
        "fingerprint": fp_info,
        "is_default": sid == default_slot_id,
        "exe_name": paths["exe_name"],
        "exe_ready": os.path.exists(paths["exe_path"]),
        "desktop_version": _read_slot_desktop_version(sid, state.slots_dir),
        "cli_exe_name": paths["cli_exe_name"],
        "cli_ready": os.path.isfile(paths["cli_exe_path"]),
        "launch_cli_script": paths["launch_cli_script"],
        "external_mcp_warnings": ext_mcp_warns,
        "runtime": rt,
        "starting": is_starting,
        "port_alive": port_alive,
        "firewall": fw,
        "lock_state": lk,
        "logged_in": login,
        "geo": geo,
        "tz_check": tz_cmp,
        "cnt_48h": cnt_48h,
        "last_gate": last_gate,
        "last_audit": last_audit,
        "last_purity": last_purity,
        "logs": _read_tail_logs(sid, state.slots_dir, 80),
    }


def _redact_public_ips(text: str) -> str:
    """Mask public IPv4/IPv6 addresses, emails, and OS user profile paths in diagnostic reports."""
    s = str(text or "")

    def _sub_v4(m: re.Match) -> str:
        ip = m.group(0)
        if ip.startswith(("127.", "0.0.0.", "10.", "192.168.", "169.254.")):
            return ip
        return "[REDACTED_IP]" if config.is_public_ipv4(ip) else ip

    s = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", _sub_v4, s)

    def _sub_v6(m: re.Match) -> str:
        tok = m.group(0)
        if tok.count(":") < 2 or tok in ("::1", "::"):
            return tok
        try:
            addr = ipaddress.IPv6Address(tok)
            if addr.is_loopback or addr.is_unspecified:
                return tok
            return "[REDACTED_IPV6]"
        except ValueError:
            return tok

    s = re.sub(r"(?<![A-Za-z0-9:])[0-9a-fA-F:]{2,39}(?![A-Za-z0-9:])", _sub_v6, s)
    s = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]", s)
    s = re.sub(r"(?i)([A-Z]:[\\/]+Users[\\/]+)[^\\/\s\"'`]+", r"\1[USER]", s)
    s = re.sub(r"(/(?:Users|home)/)[^/\s\"'`]+", r"\1[USER]", s)
    s = re.sub(
        r"(?i)(\b(?:password|passwd|secret|uuid|token|obfs-password|public-key|short-id)\b\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,}\]\r\n]+)",
        r"\1[REDACTED]",
        s,
    )
    s = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", s)
    s = re.sub(r"://[^/\s:@]+:[^/\s@]+@", "://[REDACTED]@", s)
    s = re.sub(r"(?i)claude://[^\s\"'<>]+", "claude://[REDACTED_URI]", s)
    s = re.sub(r"(?i)(cwd=)(?:[A-Z]:[\\/]|/)[^,)\r\n]+", r"\1[REDACTED_PATH]", s)
    return s


def build_sanitized_diagnostic_report(state: PanelState, slot_id: str = "") -> str:
    """Generate a privacy-safe Markdown diagnostic bundle for GitHub Issue troubleshooting."""
    ov = build_overview(state)
    slots = ov.get("slots") or []
    slot = next((s for s in slots if s["id"] == slot_id), slots[0] if slots else None)
    lines = [
        "### SBClaude v2.7 脱敏诊断报告（已自动打码公网 IPv4/IPv6、邮箱与系统用户名，不含任何代理密码）",
        f"- **OS / Platform**: `{ov['platform']}` (`{sys.platform}`)",
        f"- **Python**: `{sys.version.split()[0]}`",
        f"- **Mihomo 就绪**: `{ov['mihomo_ready']}` | **严格模式**: `{ov['strict_mode']}` | **Cowork 禁用**: `{ov['disable_cowork']}` | **宿主机 TUN 探测**: `{ov['host_tun_detected']}` | **开机自启**: `{ov['autostart_enabled']}`",
        f"- **桌面模板**: `ready={ov['template']['ready']} ver={ov['template']['version'] or 'N/A'}` | **CLI 模板**: `ready={ov['cli_template']['ready']} ver={ov['cli_template']['version'] or 'N/A'}`",
        f"- **系统旧残留数**: `{len((ov.get('env_quick') or {}).get('residue', {}).get('items', []))}` | **OS 时区**: `{(ov.get('env_quick') or {}).get('os_tz', {}).get('tz', '')}`",
    ]
    if slot:
        lines.extend([
            "",
            f"#### 槽位 `{slot['id']}` 状态",
            f"- **模式/线路/端口**: `{slot['mode']}` (`{slot.get('route_style', '')}`) / `127.0.0.1:{slot['local_port']}` | **运行中**: `{slot['runtime']['any_running']}` | **拉闸**: `{slot['lock_state']['locked']}`",
            f"- **防火墙**: `{slot['firewall']['summary']}` ({slot['firewall']['covered']}/{slot['firewall']['total']})",
            f"- **时区比对**: `{slot['tz_check'].get('summary', '')}`",
        ])
        if slot.get("last_gate"):
            g = slot["last_gate"]
            lines.append(f"- **最近 6 维门禁**: `{g['passed']}/{g['total']}` -> " + "; ".join(f"{d['title']}={'OK' if d['ok'] else 'FAIL'}({d['summary']})" for d in g.get("dims", [])))
        if slot.get("last_audit"):
            a = slot["last_audit"]
            lines.append(f"- **最近 11 项体检**: `{a['passed']}/{a['total']}` ({a.get('checked_at', '')})")
        logs = slot.get("logs") or []
        if logs:
            lines.append("\n#### 最近日志（已脱敏）\n```text")
            lines.extend(logs[-25:])
            lines.append("```")
    return _redact_public_ips("\n".join(lines))


def _are_safe_shortcuts_ready() -> bool:
    if platform_util.IS_WINDOWS:
        home = os.path.expanduser("~")
        return any(
            os.path.isfile(os.path.join(d, "Claude 桌面版 (安全防护).lnk"))
            for d in (os.path.join(home, "Desktop"), os.path.join(home, "OneDrive", "Desktop"))
        )
    if platform_util.IS_MACOS:
        return os.path.isdir(os.path.expanduser("~/Applications/Claude 桌面版 (安全防护).app"))
    return True


def build_overview(state: PanelState) -> dict:
    slots = state.store.list_slots()
    default_slot = state.store.get_default_slot(prefs_path=state.prefs_json)
    default_id = default_slot["id"] if default_slot else ""
    env_quick = state.get_env_quick_cached()
    os_tz = env_quick["os_tz"]

    items: list[dict] = []
    if slots:
        with ThreadPoolExecutor(max_workers=min(6, len(slots))) as ex:
            futs = [ex.submit(_inspect_slot_overview, state, s, default_id, os_tz) for s in slots]
            items = [f.result() for f in futs]

    with state.lock:
        dl_st = dict(state.dl_state)
        cli_dl_st = dict(state.cli_dl_state)
        upg_st = dict(state.upgrade_state)
        state.last_running_slots_count = sum(1 for it in items if (it.get("runtime") or {}).get("any_running"))

    host_route_ip = platform_util.get_local_route_ip()
    upg_backup_cnt = 0
    try:
        if os.path.isdir(config.DATA_ROOT):
            for nm in os.listdir(config.DATA_ROOT):
                if nm.startswith(("template-archive-", "cli-template-archive-")) and os.path.isdir(os.path.join(config.DATA_ROOT, nm)):
                    upg_backup_cnt += 1
        for s_it in slots:
            sroot = config.slot_paths(s_it["id"], state.slots_dir)["root"]
            if os.path.isdir(sroot):
                for nm in os.listdir(sroot):
                    if nm.startswith(("desktop-archive-", "cli-archive-")):
                        upg_backup_cnt += 1
    except OSError:
        pass
    return {
        "ok": True,
        "version": "2.7.3",
        "edition": "app" if config.IS_FROZEN else "lite",
        "platform": "windows" if platform_util.IS_WINDOWS else ("macos" if platform_util.IS_MACOS else sys.platform),
        "host_os_kind": slot_browser_fp.current_host_os_kind(),
        "shortcuts_ready": _are_safe_shortcuts_ready(),
        "repo_root": config.DATA_ROOT,
        "data_root": config.DATA_ROOT,
        "panel_url": f"http://{config.PANEL_HOST}:{state.port}/",
        "host_route_ip": host_route_ip,
        "host_tun_detected": _is_host_tun_fake_ip(host_route_ip),
        "upgrade_backups_count": upg_backup_cnt,
        "autostart_enabled": platform_util.get_autostart_enabled(),
        "strict_mode": state.is_strict_mode(),
        "disable_cowork": state.is_disable_cowork(),
        "default_slot_id": default_id,
        "next_free_port": state.store.next_free_port(),
        "adspower_ready": bool(platform_util.find_adspower_exe()),
        "chromium_ready": bool(platform_util.find_chromium_browser_exe()),
        "available_browsers": platform_util.list_installed_chromium_browsers(),
        "original_os_tz": str(config.load_prefs(state.prefs_json).get("original_os_tz") or ""),
        "mihomo_ready": os.path.isfile(slot_mihomo.CG_MIHOMO_EXE) or bool(slot_mihomo.find_source_mihomo()),
        "ip_pool_count": len(state.ip_pool.list_items()),
        "sub_count": len(state.sub_store.list_subs()),
        "template": template_downloader.get_template_info(),
        "cli_template": template_downloader.get_cli_template_info(),
        "download_state": dl_st,
        "cli_download_state": cli_dl_st,
        "upgrade_state": upg_st,
        "pending_uri": state.get_pending_uri_public(),
        "env_quick": env_quick,
        "slots": items,
    }


def build_routes_overview(state: PanelState) -> dict:
    slots = state.store.list_slots()
    bound = []
    for s in slots:
        sid = s["id"]
        port = int(s["local_port"])
        bound.append({
            "slot_id": sid,
            "slot_name": s["name"],
            "expected_exit_ip": s["expected_exit_ip"],
            "local_port": port,
            "mode": s.get("mode", "mihomo"),
            "route_style": s.get("route_style", "self_hosted"),
            "upstream_display": s.get("upstream_display", ""),
            "expire_at": s.get("expire_at", ""),
            "tz": s.get("tz", "America/Los_Angeles"),
            "geo": slot_guard.get_cached_geo(s["expected_exit_ip"]),
            "port_alive": slot_guard.is_local_port_open(port, timeout=0.3),
            "running": slot_watchdog.is_slot_running(sid, state.slots_dir)["any_running"],
        })

    standby = []
    for it in state.ip_pool.list_items():
        standby.append({
            "id": it["id"],
            "label": it["label"],
            "mode": it.get("mode", "mihomo"),
            "route_style": it.get("route_style", "self_hosted"),
            "expected_exit_ip": it["expected_exit_ip"],
            "upstream_display": it.get("upstream_display", ""),
            "expire_at": it.get("expire_at", ""),
            "tz": it.get("tz", "America/Los_Angeles"),
            "geo": slot_guard.get_cached_geo(it["expected_exit_ip"]),
        })

    return {
        "ok": True,
        "bound": bound,
        "standby": standby,
        "mihomo_ready": os.path.isfile(slot_mihomo.CG_MIHOMO_EXE) or bool(slot_mihomo.find_source_mihomo()),
        "next_free_port": state.store.next_free_port(),
    }


def diagnose_slot_issues(state: PanelState, slot: dict) -> dict:
    """Inspect a slot for actionable security/configuration issues and report what can be 1-click auto-fixed."""
    sid = slot["id"]
    port = int(slot["local_port"])
    paths = config.slot_paths(sid, state.slots_dir)
    tpl = template_downloader.get_template_info()
    fw = state.get_fw_cached(sid, port)
    lk = slot_guard.get_lock_state(sid, state.slots_dir)
    env_quick = state.get_env_quick_cached()
    os_tz = env_quick["os_tz"]
    geo = slot_guard.get_cached_geo(slot["expected_exit_ip"])
    tz_cmp = platform_util.compare_os_tz_with_exit_geo(os_tz, geo)
    res_items = (env_quick.get("residue") or {}).get("items") or []

    exe_ok = os.path.exists(paths["exe_path"])
    disable_cowork = state.is_disable_cowork()
    blocker_ok = (
        os.path.isfile(os.path.join(paths["user_data_dir"], "claude-code"))
        and os.path.isfile(os.path.join(paths["user_data_dir"], "claude-code-fixed"))
        and (
            (not disable_cowork)
            or all(os.path.isfile(os.path.join(paths["user_data_dir"], n)) for n in ("claude-code-vm", "vm_bundles", "ssh-cli-cache"))
        )
    )
    settings_ok = False
    if os.path.isfile(paths["settings_path"]):
        try:
            with open(paths["settings_path"], "r", encoding="utf-8") as f:
                st_j = json.load(f)
            req_env = slot_guard.required_slot_env(slot, slots_dir=state.slots_dir)
            st_env = st_j.get("env") if isinstance(st_j.get("env"), dict) else {}
            settings_ok = all(st_env.get(k) == v for k, v in req_env.items())
        except Exception:
            settings_ok = False

    checks = [
        {
            "key": "desktop_exe",
            "title": "隔离桌面客户端副本",
            "ok": exe_ok,
            "auto_fixable": (not exe_ok) and bool(tpl.get("ready")),
            "severity": "error" if not exe_ok else "ok",
            "detail": f"{paths['exe_name']} 已就绪" if exe_ok else ("官方绿色母版已就绪，一键修复将自动同步" if tpl.get("ready") else "尚未下载官方桌面母版，请先在下方下载"),
        },
        {
            "key": "settings_blocker",
            "title": "防封环境变量与自动解压阻断",
            "ok": settings_ok and blocker_ok,
            "auto_fixable": not (settings_ok and blocker_ok),
            "severity": "warn" if not (settings_ok and blocker_ok) else "ok",
            "detail": "20 项防封变量、红线权限与 claude-code 占位文件完整" if (settings_ok and blocker_ok) else "检测到防封配置缺失或漂移，可一键自愈写回",
        },
        {
            "key": "lock_state",
            "title": "Fail-Closed 拉闸锁定状态",
            "ok": not lk["locked"],
            "auto_fixable": bool(lk["locked"]),
            "severity": "error" if lk["locked"] else "ok",
            "detail": "未锁定，可正常受保护启动" if not lk["locked"] else f"已锁定：{lk['reason']}",
        },
        {
            "key": "firewall",
            "title": "内核数学补集防火墙死锁",
            "ok": bool(fw["ok"]),
            "auto_fixable": (not fw["ok"]) and (exe_ok or os.path.exists(paths["cli_exe_path"])),
            "severity": "error" if not fw["ok"] else "ok",
            "detail": fw["summary"],
        },
        {
            "key": "timezone",
            "title": "本机系统时区与出口一致",
            "ok": bool(tz_cmp.get("ok")),
            "auto_fixable": not bool(tz_cmp.get("ok")),
            "target_tz": (geo or {}).get("timezone") or slot.get("tz") or "America/Los_Angeles",
            "severity": "warn" if not tz_cmp.get("ok") else "ok",
            "detail": tz_cmp.get("summary") or "系统时区正常",
        },
        {
            "key": "legacy_residue",
            "title": "本机旧 Claude 裸连残留",
            "ok": len(res_items) == 0,
            "auto_fixable": False,
            "severity": "warn" if res_items else "ok",
            "detail": "系统环境纯净无残留" if not res_items else f"发现 {len(res_items)} 处旧残留（请到「环境清理」勾选白盒归档）",
        },
    ]
    issue_count = sum(1 for c in checks if not c["ok"])
    fixable_count = sum(1 for c in checks if (not c["ok"]) and c["auto_fixable"])
    return {
        "ok": True,
        "slot_id": sid,
        "healthy": issue_count == 0,
        "issue_count": issue_count,
        "fixable_count": fixable_count,
        "checked_at": time.strftime("%H:%M:%S"),
        "checks": checks,
    }


def auto_fix_slot_issues(
    state: PanelState,
    slot: dict,
    *,
    fix_firewall: bool = False,
    fix_tz: bool = False,
    flush_dns: bool = True,
) -> dict:
    """Safely auto-heal detected slot issues without deleting any user files."""
    sid = slot["id"]
    paths = config.slot_paths(sid, state.slots_dir)
    fixed: list[str] = []
    errors: list[str] = []

    # 1. Sync desktop binary from template if template is ready and slot exe is missing
    if not os.path.exists(paths["exe_path"]) and template_downloader.get_template_info().get("ready"):
        try:
            slot_guard.provision_slot_files(slot, slots_dir=state.slots_dir)
            fixed.append("已从官方绿色母版同步本槽位独立桌面程序")
        except Exception as exc:
            errors.append(f"同步桌面程序失败：{exc}")

    # 2. Always heal settings.json anti-leak env vars + claude_desktop_config.json (Cowork/MCP) + read-only blockers
    try:
        disable_cowork = state.is_disable_cowork()
        slot_guard.heal_slot_settings_env(slot, slots_dir=state.slots_dir)
        slot_guard.ensure_claude_code_blocker_file(paths["user_data_dir"], disable_cowork=disable_cowork)
        slot_guard.heal_slot_desktop_config(slot, slots_dir=state.slots_dir, disable_cowork=disable_cowork)
        fixed.append("已自愈防封环境变量、红线权限、Cowork 禁用与 MCP 代理注入")
    except Exception as exc:
        errors.append(f"防封配置自愈失败：{exc}")

    # 3. Clear lock state only when NOT locked by a runtime IP-drift/leak emergency (those require explicit 6-dim recheck)
    lk = slot_guard.get_lock_state(sid, state.slots_dir)
    if lk["locked"]:
        lreason = str(lk.get("reason") or "")
        is_leak_lock = any(k in lreason for k in ("漂移", "泄露", "非专属", "UDP", "受限"))
        if is_leak_lock:
            errors.append("该槽位因出口漂移/泄露被紧急拉闸，请点击「🔄 一键复检解锁并重启」通过 6 维实测后再解锁")
        else:
            try:
                slot_guard.set_lock_state(sid, False, "用户一键检测修复解锁", slots_dir=state.slots_dir)
                fixed.append("已解除拉闸锁定状态")
            except Exception as exc:
                errors.append(f"解锁失败：{exc}")

    # 4. Flush local DNS cache (safe, fast, zero data risk)
    if flush_dns:
        try:
            dns_r = platform_util.flush_dns_cache()
            if dns_r.get("ok"):
                fixed.append("已刷新本机 DNS 解析缓存")
        except Exception as exc:
            errors.append(f"刷新 DNS 缓存失败：{exc}")

    # 5. Optional firewall re-lock (triggers UAC on Windows)
    if fix_firewall:
        fw = slot_guard.check_slot_firewall(sid, int(slot["local_port"]), state.slots_dir)
        if not fw["ok"] and (os.path.exists(paths["exe_path"]) or os.path.exists(paths["cli_exe_path"])):
            try:
                _apply_slot_firewall(slot, state.slots_dir, remove_only=False)
                state.invalidate_fw_cache(sid)
                fixed.append("已重新施加内核级数学补集防火墙死锁")
            except Exception as exc:
                errors.append(f"防火墙死锁修复失败：{exc}")

    # 6. Optional OS timezone sync (auto-backs up original timezone)
    if fix_tz:
        env_q = state.get_env_quick_cached()
        geo = slot_guard.get_cached_geo(slot["expected_exit_ip"])
        tz_cmp = platform_util.compare_os_tz_with_exit_geo(env_q["os_tz"], geo)
        if not tz_cmp.get("ok"):
            target_tz = (geo or {}).get("timezone") or slot.get("tz") or "America/Los_Angeles"
            try:
                cur_prefs = config.load_prefs(state.prefs_json)
                cur_os = env_q["os_tz"]
                platform_util.apply_os_timezone(target_tz)
                if not cur_prefs.get("original_os_tz") and cur_os.get("tz"):
                    config.save_prefs({"original_os_tz": cur_os["tz"]}, path=state.prefs_json)
                with state.lock:
                    state.env_cache = (0.0, {})
                fixed.append(f"已同步系统时区至 {target_tz}（原时区已自动备份）")
            except Exception as exc:
                errors.append(f"同步系统时区失败：{exc}")

    state.invalidate_fw_cache(sid)
    state.invalidate_slot_gate(sid)
    slot_guard.append_slot_log(
        sid,
        f"[AutoFix] 一键修复完成：已修复 {len(fixed)} 项" + (f"，{len(errors)} 项需手动处理" if errors else ""),
        "OK" if not errors else "WARN",
        state.slots_dir,
    )
    diag = diagnose_slot_issues(state, slot)
    return {"ok": len(errors) == 0, "fixed": fixed, "errors": errors, "diagnosis": diag}


def _apply_slot_firewall(slot: dict, slots_dir: str, *, remove_only: bool = False) -> dict:
    sid = slot["id"]
    port = int(slot["local_port"])
    slot_watchdog.stop_slot_processes(sid, slots_dir)

    if platform_util.IS_WINDOWS:
        ps_script = config.WIN_FW_SCRIPT
        if not os.path.isfile(ps_script):
            raise FileNotFoundError(f"防火墙脚本缺失: {ps_script}")
        extra = " -RemoveOnly" if remove_only else ""
        arg_list = f'-NoProfile -ExecutionPolicy Bypass -File "{ps_script}" -SlotId "{sid}" -AllowedPort {port} -SlotsDir "{slots_dir}"{extra}'
        safe_args = arg_list.replace("'", "''")
        ps_elev = f"$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '{safe_args}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
        res = platform_util.run_quiet(["powershell.exe", "-NoProfile", "-Command", ps_elev], timeout=120)
        fw = slot_guard.check_slot_firewall(sid, port, slots_dir)
        action_txt = "移除死锁" if remove_only else "施加死锁"
        slot_guard.append_slot_log(sid, f"[Firewall] UAC {action_txt}结束 rc={res.returncode} | {fw['summary']}", "OK" if (res.returncode == 0 and (remove_only or fw["ok"])) else "WARN", slots_dir)
        if remove_only and res.returncode != 0:
            raise RuntimeError(f"防火墙规则移除未完成（请确认已允许管理员 UAC 弹窗，rc={res.returncode}）")
        if not remove_only and not fw["ok"]:
            raise RuntimeError(f"防火墙校验未全部通过（请确认已允许管理员 UAC 弹窗）: {fw['summary']}")
        return {"ok": True, "firewall": fw, "removed": remove_only}

    cmd = f'sudo bash "{config.MAC_PF_SCRIPT}" "{sid}" {port}' + (" --remove" if remove_only else "")
    return {
        "ok": True,
        "manual_cmd": cmd,
        "removed": remove_only,
        "message": f"请在 macOS 终端运行以下命令{'移除' if remove_only else '启用'}系统级 PF 锚点：\n{cmd}",
        "firewall": slot_guard.check_slot_firewall(sid, port, slots_dir),
    }


def _start_slot_desktop(state: PanelState, slot: dict, *, uri_arg: str = "") -> dict:
    sid = slot["id"]
    clean_uri = slot_watchdog.validate_claude_uri(uri_arg) if uri_arg else ""
    with state.get_slot_start_lock(sid):
        rt = slot_watchdog.is_slot_running(sid, state.slots_dir)
        if rt["running"]:
            if clean_uri:
                slot_watchdog.deliver_claude_uri(slot, clean_uri, state.slots_dir)
                return {"ok": True, "delivered": True, "message": f"已精准投递登录回调到运行中的槽位「{slot['name']}」"}
            slot_watchdog.focus_slot_window(sid, state.slots_dir)
            return {"ok": True, "focused": True, "message": "桌面端已在运行，已切回前台窗口"}

        paths = config.slot_paths(sid, state.slots_dir)
        if not os.path.exists(paths["exe_path"]):
            raise RuntimeError("请先在概览台下载「官方桌面模板」，再同步并启动本槽位")
        fw = slot_guard.check_slot_firewall(sid, int(slot["local_port"]), state.slots_dir)
        if not fw["ok"]:
            raise RuntimeError(f"Fail-Closed 拦截：请先施加防火墙死锁（{fw['summary']}）")
        lk = slot_guard.get_lock_state(sid, state.slots_dir)
        if lk["locked"]:
            raise RuntimeError(f"Fail-Closed 拦截：槽位已拉闸锁定（{lk['reason']}），请先复检解锁")

        now = time.monotonic()
        with state.lock:
            prev_start = state.starting_slots.get(sid, 0.0)
            if prev_start and (now - prev_start) < 20.0:
                return {"ok": True, "starting": True, "message": "守护进程正在完成出口体检并启动窗口，请稍候，无需重复点击"}
            state.starting_slots[sid] = now

        kwargs: dict = {"cwd": config.REPO_ROOT}
        if platform_util.IS_WINDOWS:
            kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        wd_args = ["--slot", sid, "--slots-json", state.slots_json, "--slots-dir", state.slots_dir]
        if clean_uri:
            wd_args.extend(["--uri", clean_uri])
        try:
            proc = subprocess.Popen(
                platform_util.build_internal_cmd("slot_watchdog", wd_args),
                **kwargs,
            )
        except Exception:
            with state.lock:
                state.starting_slots.pop(sid, None)
            raise
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            with state.lock:
                state.starting_slots.pop(sid, None)
            logs = _read_tail_logs(sid, state.slots_dir, 6)
            last_err = next((x for x in reversed(logs) if "[ERROR]" in x), logs[-1] if logs else f"退出码 {rc}")
            raise RuntimeError(f"启动门禁拦截：{last_err}")
        if slot_watchdog.is_slot_running(sid, state.slots_dir)["running"]:
            with state.lock:
                state.starting_slots.pop(sid, None)
            return {"ok": True, "message": f"槽位 {sid} 已通过 6 维门禁并受保护启动"}
        time.sleep(0.35)
    return {"ok": True, "starting": True, "message": "守护进程正在完成出口体检并启动窗口，请稍候 2 秒"}


def _rogue_hunter_loop(state: PanelState) -> None:
    """Ensure no SBClaude slot binary (Desktop, CLI, or Fingerprint Browser) runs without an active watchdog or while locked."""
    while not state.stop_bg.wait(3.0):
        try:
            running_cnt = 0
            for slot in state.store.list_slots():
                sid = slot["id"]
                rt = slot_watchdog.is_slot_running(sid, state.slots_dir)
                if rt["any_running"]:
                    running_cnt += 1
                if not (rt["app_pids"] or rt["cli_pids"] or rt["browser_pids"]):
                    continue
                lk = slot_guard.get_lock_state(sid, state.slots_dir)
                if lk["locked"] or not rt["watchdog_alive"]:
                    slot_watchdog.stop_slot_processes(sid, state.slots_dir)
                    slot_guard.append_slot_log(
                        sid,
                        "[RogueHunter] 发现脱离看门狗或拉闸状态的槽位进程，已自动强杀防泄流",
                        "WARN",
                        state.slots_dir,
                    )
            with state.lock:
                state.last_running_slots_count = running_cnt
        except Exception:
            pass


def _periodic_audit_loop(state: PanelState) -> None:
    """Run 11-item deep leak audit every 30 minutes on active running slots."""
    while not state.stop_bg.wait(1800.0):
        try:
            slots = state.store.list_slots()
            for slot in slots:
                sid = slot["id"]
                rt = slot_watchdog.is_slot_running(sid, state.slots_dir)
                if rt["any_running"]:
                    with state.get_slot_probe_lock(sid):
                        rep = slot_audit.run_deep_audit(slot, slots, slots_dir=state.slots_dir, store=state.store)
                    with state.lock:
                        state.last_audits[sid] = rep
                    slot_guard.append_slot_log(
                        sid,
                        f"[AutoAudit] 30分钟周期深度体检完成: {rep['passed']}/{rep['total']}",
                        "OK" if rep["ok"] else "WARN",
                        state.slots_dir,
                    )
        except Exception:
            pass


def _resolve_proxy_source(state: PanelState, payload: dict) -> tuple[str, str, int]:
    slot_id = str(payload.get("slot_id") or "").strip()
    if slot_id:
        slot = state.store.get(slot_id)
        if not slot:
            raise ValueError(f"未找到槽位: {slot_id}")
        mode = str(slot.get("mode") or "mihomo")
        if mode == "external":
            return "external", "", int(slot["local_port"])
        raw = state.store.decrypt_upstream(slot)
        if mode == "bridge" and isinstance(raw, dict):
            user_part = f"{raw['username']}:{raw['password']}@" if raw.get("username") else ""
            return "bridge", f"{raw['scheme']}://{user_part}{raw['host']}:{raw['port']}", 0
        return "mihomo", str(raw), 0

    default_slot = state.store.get_default_slot(prefs_path=state.prefs_json)
    if default_slot:
        return _resolve_proxy_source(state, {"slot_id": default_slot["id"]})
    raise ValueError("请先新建并保存至少一个代理槽位，才能通过独立住宅代理安全下载官方模板")


def _resolve_upstream_from_body(state: PanelState, body: dict) -> tuple[str, str, str, str]:
    """Resolve (mode, upstream_raw, route_style, expire_at) from pool_id, sub relay chain, or direct input."""
    pool_id = str(body.get("pool_id") or "").strip()
    if pool_id:
        item = state.ip_pool.get(pool_id)
        if not item:
            raise ValueError(f"未找到备用静态住宅 IP: {pool_id}")
        raw = state.ip_pool.decrypt_upstream_raw(item)
        return (
            str(item.get("mode") or "mihomo"),
            raw,
            str(item.get("route_style") or "self_hosted"),
            str(body.get("expire_at") or item.get("expire_at") or ""),
        )

    sub_id = str(body.get("sub_id") or "").strip()
    relay_name = str(body.get("relay_name") or "").strip()
    residential_raw = str(body.get("residential_raw") or "").strip()
    req_style = str(body.get("route_style") or "").strip().lower()
    if sub_id and relay_name:
        relay_yaml = state.sub_store.get_node_raw_yaml(sub_id, relay_name)
        if req_style == "sub_direct" or (not residential_raw and req_style != "chain_relay"):
            single_yaml = subscription_store.compose_direct_sub_mihomo_yaml(relay_yaml, relay_name)
            return "mihomo", single_yaml, "sub_direct", str(body.get("expire_at") or "")
        combined_yaml = subscription_store.compose_chained_mihomo_yaml(relay_yaml, relay_name, residential_raw)
        return "mihomo", combined_yaml, "chain_relay", str(body.get("expire_at") or "")

    mode = str(body.get("mode") or "mihomo").strip().lower()
    route_style = str(body.get("route_style") or ("self_hosted" if mode == "mihomo" else mode)).strip().lower()
    return mode, str(body.get("upstream_raw") or ""), route_style, str(body.get("expire_at") or "")


def _is_path_within(candidate: str, allowed_root: str) -> bool:
    try:
        c = os.path.normcase(os.path.realpath(candidate))
        r = os.path.normcase(os.path.realpath(allowed_root))
        return c == r or c.startswith(r + os.sep)
    except OSError:
        return False


def _read_ui_asset(filename: str) -> bytes | None:
    if filename not in ("index.html", "app.css", "app.js"):
        return None
    full = os.path.join(config.UI_DIR, filename)
    if not os.path.isfile(full):
        return None
    with open(full, "rb") as f:
        return f.read()


def make_handler(state: PanelState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _check_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if not host:
                return False
            if state.port > 0:
                return host in (f"127.0.0.1:{state.port}", f"localhost:{state.port}")
            return host.split(":")[0] in ("127.0.0.1", "localhost")

        def _check_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True
            parsed = urllib.parse.urlsplit(origin)
            if parsed.hostname not in ("127.0.0.1", "localhost"):
                return False
            if state.port > 0 and parsed.port != state.port:
                return False
            return True

        def _check_api_token(self) -> bool:
            tok = str(self.headers.get("X-SBClaude-Token") or "").strip()
            return bool(tok) and hmac.compare_digest(tok, state.api_token)

        def _send_json(self, code: int, data: dict) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code: int, body: bytes, content_type: str, *, no_store: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if no_store:
                self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self, max_bytes: int = 524288) -> dict:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > max_bytes:
                raise ValueError("请求体过大")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def do_GET(self) -> None:
            if not self._check_host():
                self._send_json(403, {"ok": False, "error": "Forbidden Host header"})
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                if path == "/":
                    html = _read_ui_asset("index.html")
                    if html is None:
                        self.send_error(500, "UI index.html missing")
                        return
                    html = html.replace(b"__SBCLAUDE_TOKEN__", state.api_token.encode("ascii"))
                    self._send_bytes(200, html, "text/html; charset=utf-8", no_store=True)
                    return
                if path == "/ui/app.css":
                    css = _read_ui_asset("app.css")
                    if css is None:
                        self.send_error(404)
                        return
                    self._send_bytes(200, css, "text/css; charset=utf-8", no_store=True)
                    return
                if path == "/ui/app.js":
                    js = _read_ui_asset("app.js")
                    if js is None:
                        self.send_error(404)
                        return
                    self._send_bytes(200, js, "application/javascript; charset=utf-8", no_store=True)
                    return
                if path == "/favicon.ico":
                    ico = os.path.join(config.ASSETS_DIR, "claudeguard.ico")
                    if os.path.isfile(ico):
                        with open(ico, "rb") as f:
                            self._send_bytes(200, f.read(), "image/x-icon")
                        return
                    self.send_error(404)
                    return
                if path == "/assets/claudeguard.png":
                    png = os.path.join(config.ASSETS_DIR, "claudeguard.png")
                    if os.path.isfile(png):
                        with open(png, "rb") as f:
                            self._send_bytes(200, f.read(), "image/png")
                        return
                    self.send_error(404)
                    return
                if path in ("/assets/scene.svg", "/assets/claudeguard.svg"):
                    fn = os.path.basename(path)
                    svg_p = os.path.join(config.ASSETS_DIR, fn)
                    if os.path.isfile(svg_p):
                        with open(svg_p, "rb") as f:
                            self._send_bytes(200, f.read(), "image/svg+xml; charset=utf-8")
                        return
                    self.send_error(404)
                    return
                if path == "/api/health":
                    self._send_json(200, {
                        "ok": True,
                        "app": "SBClaude",
                        "version": "2.7.3",
                        "edition": "app" if config.IS_FROZEN else "lite",
                        "pid": os.getpid(),
                        "port": state.port,
                    })
                    return
                if path == "/api/diagnostic/export":
                    sid = (qs.get("slot_id") or [""])[0]
                    self._send_json(200, {"ok": True, "markdown": build_sanitized_diagnostic_report(state, sid)})
                    return
                if path == "/api/overview":
                    self._send_json(200, build_overview(state))
                    return
                if path == "/api/template/status":
                    with state.lock:
                        ds, cds = dict(state.dl_state), dict(state.cli_dl_state)
                    self._send_json(200, {
                        "ok": True,
                        "template": template_downloader.get_template_info(),
                        "cli_template": template_downloader.get_cli_template_info(),
                        "download_state": ds,
                        "cli_download_state": cds,
                    })
                    return
                if path == "/api/slot/connections":
                    sid = (qs.get("slot_id") or [""])[0]
                    slot = state.store.get(sid)
                    if not slot:
                        self._send_json(404, {"ok": False, "error": "未找到槽位"})
                        return
                    live = slot_audit.query_slot_live_connections(sid, int(slot["local_port"]), state.slots_dir)
                    self._send_json(200, {**live, "safe": bool(live.get("ok")), "ok": True})
                    return
                if path == "/api/slot/route_hits":
                    sid = (qs.get("slot_id") or [""])[0]
                    slot = state.store.get(sid) if sid else state.store.get_default_slot(prefs_path=state.prefs_json)
                    if not slot:
                        self._send_json(200, {"ok": True, "slot_id": "", "all_hits": [], "claude_hits": [], "blocked_hits": [], "counts": {"total": 0, "claude": 0, "blocked": 0, "active_conns": 0}})
                        return
                    self._send_json(200, slot_account.get_slot_route_hits(slot, state.slots_dir))
                    return
                if path == "/api/slot/diagnose":
                    sid = (qs.get("slot_id") or [""])[0]
                    slot = state.store.get(sid) if sid else state.store.get_default_slot(prefs_path=state.prefs_json)
                    if not slot:
                        self._send_json(404, {"ok": False, "error": "未找到槽位"})
                        return
                    self._send_json(200, diagnose_slot_issues(state, slot))
                    return
                if path == "/api/slot/fingerprint":
                    sid = (qs.get("slot_id") or [""])[0]
                    slot = state.store.get(sid) if sid else state.store.get_default_slot(prefs_path=state.prefs_json)
                    if not slot:
                        self._send_json(404, {"ok": False, "error": "未找到槽位"})
                        return
                    geo = slot_guard.get_cached_geo(slot["expected_exit_ip"])
                    fp = slot_browser_fp.ensure_slot_fingerprint(slot, state.slots_dir, geo=geo)
                    paths = config.slot_paths(slot["id"], state.slots_dir)
                    bdir_mb = round(slot_account._dir_size_bytes(paths["browser_data_dir"], use_cache=False) / (1024 * 1024), 2) if os.path.isdir(paths["browser_data_dir"]) else 0.0
                    rt = slot_watchdog.is_slot_running(slot["id"], state.slots_dir)
                    login_st = slot_guard.detect_slot_logged_in(slot["id"], state.slots_dir)
                    with state.lock:
                        last_purity = state.last_purities.get(slot["id"])
                    standby_ips = [
                        {
                            "id": it["id"],
                            "label": it["label"],
                            "expected_exit_ip": it["expected_exit_ip"],
                            "mode": it.get("mode", "mihomo"),
                            "tz": it.get("tz", "America/Los_Angeles"),
                        }
                        for it in state.ip_pool.list_items()
                    ]
                    self._send_json(200, {
                        "ok": True,
                        "slot_id": slot["id"],
                        "slot_name": slot["name"],
                        "expected_exit_ip": slot["expected_exit_ip"],
                        "logged_in": bool(login_st.get("logged_in")),
                        "geo": geo,
                        "last_purity": last_purity,
                        "fingerprint": fp,
                        "browser_data_mb": bdir_mb,
                        "browser_running": bool(rt.get("browser_running")),
                        "available_browsers": platform_util.list_installed_chromium_browsers(),
                        "standby_ips": standby_ips,
                        "check_url": slot_browser_fp.DEFAULT_CHECK_URL,
                    })
                    return
                if path == "/api/disk/overview":
                    self._send_json(200, slot_account.scan_disk_and_archives(state.store.list_slots(), state.slots_dir, config.DATA_ROOT))
                    return
                if path == "/api/routes/overview":
                    self._send_json(200, build_routes_overview(state))
                    return
                if path == "/api/routes/clash_template":
                    fn = (qs.get("file") or ["Script.js"])[0]
                    if fn not in ("Script.js", "Merge.yaml"):
                        self._send_json(400, {"ok": False, "error": "仅支持查看 Script.js 或 Merge.yaml"})
                        return
                    fp = os.path.join(config.EXAMPLES_DIR, "clash-verge", fn)
                    if not os.path.isfile(fp):
                        self._send_json(404, {"ok": False, "error": f"未找到规则模板: {fn}"})
                        return
                    with open(fp, "r", encoding="utf-8") as f:
                        self._send_json(200, {"ok": True, "filename": fn, "content": f.read()})
                    return
                if path == "/api/subs/list":
                    self._send_json(200, {"ok": True, "subscriptions": state.sub_store.list_subs()})
                    return
                if path == "/api/env/scan":
                    sid = (qs.get("slot_id") or [""])[0]
                    slot = state.store.get(sid) if sid else state.store.get_default_slot(prefs_path=state.prefs_json)
                    residue = env_cleaner.scan_legacy_residue(check_system=True)
                    os_tz = platform_util.get_os_timezone_and_region()
                    exit_geo = slot_guard.get_cached_geo(slot["expected_exit_ip"]) if slot else None
                    tz_cmp = platform_util.compare_os_tz_with_exit_geo(os_tz, exit_geo)
                    uri_reg = slot_watchdog.read_claude_uri_binding() or ""
                    self._send_json(200, {
                        "ok": True,
                        "platform": "windows" if platform_util.IS_WINDOWS else "macos",
                        "residue": residue,
                        "os_tz": os_tz,
                        "exit_geo": exit_geo,
                        "tz_check": tz_cmp,
                        "original_os_tz": str(config.load_prefs(state.prefs_json).get("original_os_tz") or ""),
                        "claude_uri_binding": uri_reg or "",
                        "slot_id": slot["id"] if slot else "",
                    })
                    return
                self._send_json(404, {"ok": False, "error": "Not found"})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})

        def do_POST(self) -> None:
            if not self._check_host() or not self._check_origin():
                self._send_json(403, {"ok": False, "error": "Forbidden cross-origin or invalid Host request"})
                return
            if not self._check_api_token():
                self._send_json(403, {"ok": False, "error": "Missing or invalid X-SBClaude-Token"})
                return
            try:
                cl_raw = int(self.headers.get("Content-Length") or "0")
                if cl_raw < 0:
                    raise ValueError("negative")
            except ValueError:
                self._send_json(400, {"ok": False, "error": "Invalid Content-Length header"})
                return
            if cl_raw > 0:
                ctype = (self.headers.get("Content-Type") or "").lower()
                if "application/json" not in ctype:
                    self._send_json(415, {"ok": False, "error": "Content-Type must be application/json"})
                    return
            path = urllib.parse.urlsplit(self.path).path
            try:
                body = self._read_json(max_bytes=(subscription_store.MAX_SUB_BYTES + 65536) if path == "/api/subs/add" else 524288)

                if path == "/api/autostart/toggle":
                    enabled = bool(body.get("enabled"))
                    now_on = platform_util.set_autostart_enabled(enabled, os.path.abspath(__file__))
                    self._send_json(200, {"ok": True, "autostart_enabled": now_on})
                    return

                if path == "/api/strict_mode/toggle":
                    enabled = bool(body.get("enabled"))
                    config.save_prefs({"strict_mode": enabled}, path=state.prefs_json)
                    self._send_json(200, {"ok": True, "strict_mode": enabled})
                    return

                if path == "/api/cowork/toggle":
                    enabled = bool(body.get("enabled"))
                    config.save_prefs({"disable_cowork": enabled}, path=state.prefs_json)
                    updated_slots = 0
                    for s in state.store.list_slots():
                        p = config.slot_paths(s["id"], state.slots_dir)
                        slot_guard.heal_slot_desktop_config(s, slots_dir=state.slots_dir, disable_cowork=enabled)
                        if enabled:
                            slot_guard.ensure_claude_code_blocker_file(p["user_data_dir"], disable_cowork=True)
                        updated_slots += 1
                    state.invalidate_slot_gate()
                    self._send_json(200, {"ok": True, "disable_cowork": enabled, "updated_slots": updated_slots})
                    return

                if path == "/api/upgrade/safe":
                    with state.lock:
                        if state.upgrade_state.get("running") or state.dl_state.get("running") or state.cli_dl_state.get("running"):
                            raise RuntimeError("已有升级或下载任务在进行中，请稍候")
                    proxy_sid = str(body.get("proxy_slot_id") or body.get("slot_id") or "").strip()
                    sync_all = bool(body.get("sync_all", True))
                    target_sid = "" if sync_all else str(body.get("slot_id") or "").strip()
                    mode, up_raw, ext_port = _resolve_proxy_source(state, {"slot_id": proxy_sid} if proxy_sid else {})
                    include_cli = bool(body.get("include_cli", template_downloader.get_cli_template_info()["ready"]))
                    with state.lock:
                        state.upgrade_state = {"running": True, "stage": "checking", "message": "正在经独立代理检查官方最新版本...", "percent": 5, "ok": None}

                    def _bg_safe_upgrade():
                        def _set_u(stage: str, msg: str, pct: int, ok: bool | None = None):
                            with state.lock:
                                state.upgrade_state = {"running": stage not in ("done", "error"), "stage": stage, "message": msg, "percent": pct, "ok": ok}
                        try:
                            chk = template_downloader.check_latest_template_version(mode=mode, upstream_raw=up_raw, external_port=ext_port)
                            slots_to_sync = [state.store.get(target_sid)] if target_sid else state.store.list_slots()
                            slots_to_sync = [s for s in slots_to_sync if s]
                            latest_ver = str(chk.get("latest_version") or "")
                            all_synced = all(
                                os.path.exists(config.slot_paths(s["id"], state.slots_dir)["exe_path"])
                                and (not latest_ver or _read_slot_desktop_version(s["id"], state.slots_dir) == latest_ver)
                                for s in slots_to_sync
                            )
                            if (not chk.get("update_available")) and (not include_cli) and (not body.get("force")) and all_synced:
                                _set_u("done", f"全部 {len(slots_to_sync)} 个槽位均已是官方最新版 v{latest_ver}，无需停机升级 ✅", 100, ok=True)
                                return

                            if chk.get("update_available") or body.get("force"):
                                _set_u("downloading", f"发现官方新版 v{chk['latest_version']}，正在安全下载并验签...", 15)
                                template_downloader.download_official_template(
                                    mode=mode, upstream_raw=up_raw, external_port=ext_port,
                                    progress_cb=lambda ev: _set_u("downloading", ev["message"], 15 + int(ev["percent"] * 0.45)),
                                )
                            else:
                                _set_u("syncing", f"桌面模板已是官方最新版 v{chk['latest_version']}，正在同步到槽位...", 60)

                            if include_cli:
                                _set_u("downloading_cli", "正在安全更新官方付费 Claude Code CLI...", 64)
                                template_downloader.download_official_cli_template(
                                    mode=mode, upstream_raw=up_raw, external_port=ext_port,
                                    progress_cb=lambda ev: _set_u("downloading_cli", ev["message"], 64 + int(ev["percent"] * 0.16)),
                                )

                            for idx, s in enumerate(slots_to_sync):
                                sid_i = s["id"]
                                _set_u("syncing", f"正在停机并同步槽位 {sid_i} 二进制副本...", min(96, 82 + idx * 3))
                                slot_watchdog.stop_slot_processes(sid_i, state.slots_dir)
                                slot_guard.rebuild_slot_desktop(s, slots_dir=state.slots_dir)
                                if include_cli and template_downloader.get_cli_template_info()["ready"]:
                                    slot_guard.provision_slot_cli(s, slots_dir=state.slots_dir, force=True)
                                if platform_util.IS_WINDOWS:
                                    _set_u("firewall", f"正在为槽位 {sid_i} 自动重新施加内核防火墙死锁（请允许 UAC）...", 92)
                                    _apply_slot_firewall(s, state.slots_dir)
                            state.invalidate_fw_cache()
                            tail = "并已自动重锁内核防火墙" if platform_util.IS_WINDOWS else "（macOS 进程隔离已同步）"
                            _set_u("done", f"安全升级完成：桌面 v{chk['latest_version']}，已同步 {len(slots_to_sync)} 个槽位{tail} ✅", 100, ok=True)
                        except Exception as exc:
                            _set_u("error", f"安全升级中止：{exc}", 100, ok=False)

                    threading.Thread(target=_bg_safe_upgrade, daemon=True).start()
                    self._send_json(200, {"ok": True, "started": True})
                    return

                if path == "/api/slot/detect_ip":
                    mode, up_raw, route_style, _ = _resolve_upstream_from_body(state, body)
                    want_anthropic = (route_style == "sub_direct") or bool(body.get("check_anthropic"))
                    if mode == "mihomo":
                        res = slot_guard.detect_mihomo_exit_ip(up_raw, check_anthropic=want_anthropic)
                    elif mode == "bridge":
                        res = slot_guard.detect_upstream_exit_ip(up_raw)
                    elif mode == "external":
                        p = config.validate_local_port(int(body.get("local_port") or 0))
                        res = slot_guard.probe_exit_ip_via_local_port(p)
                        if res.get("ok") and res.get("ip"):
                            res["geo"] = slot_guard.fetch_exit_ip_geo(p, res["ip"])
                    else:
                        raise ValueError("不支持的代理模式")
                    if route_style == "sub_direct":
                        gate_eval = slot_guard.evaluate_sub_direct_gate(res)
                        res["sub_direct_gate"] = gate_eval
                        res["allow_release"] = gate_eval["allow_release"]
                        res["blocked_region"] = gate_eval["blocked_region"]
                        state.record_sub_direct_probe(
                            str(body.get("sub_id") or ""),
                            str(body.get("relay_name") or ""),
                            str(res.get("ip") or ""),
                            bool(gate_eval["allow_release"]),
                        )
                        if not res.get("ok"):
                            raise RuntimeError(res.get("error") or gate_eval["summary"])
                        self._send_json(200, res)
                        return
                    if not res.get("ok"):
                        raise RuntimeError(res.get("error") or "出口探测失败")
                    res["blocked_region"] = bool((res.get("geo") or {}).get("blocked"))
                    self._send_json(200, res)
                    return

                if path == "/api/slot/save":
                    had_slots = len(state.store.list_slots()) > 0
                    req_sid = config.validate_slot_id(str(body.get("id") or ""))
                    prev_slot = state.store.get(req_sid)
                    mode, up_raw, route_style, exp_at = _resolve_upstream_from_body(state, body)
                    if route_style == "sub_direct":
                        need_confirm = (not prev_slot) or bool(body.get("sub_id") and body.get("relay_name"))
                        req_exit = str(body.get("expected_exit_ip") or "").strip()
                        if need_confirm:
                            if not req_exit:
                                raise ValueError("机场节点直连必须先点击「检测并锁定出口 IP」实测节点出口")
                            if not bool(body.get("sub_direct_confirmed")):
                                raise ValueError("机场节点直连必须先完成安全检测并勾选「确认风险并锁定此出口 IP」才允许放行保存")
                            state.verify_sub_direct_probe(
                                str(body.get("sub_id") or ""),
                                str(body.get("relay_name") or ""),
                                req_exit,
                            )
                            geo_chk = slot_guard.get_cached_geo(req_exit)
                            if geo_chk and geo_chk.get("blocked"):
                                cc = geo_chk.get("countryCode") or geo_chk.get("country") or "受限地区"
                                raise ValueError(f"出口 {req_exit} 位于 Anthropic 受限地区 ({cc})，Fail-Closed 硬性禁止放行")
                    if prev_slot and slot_watchdog.is_slot_running(req_sid, state.slots_dir)["any_running"]:
                        req_port = int(body.get("local_port") or prev_slot["local_port"])
                        if req_port != int(prev_slot["local_port"]) or mode != str(prev_slot["mode"]).lower():
                            raise RuntimeError("槽位正在运行中，请先停止该槽位后再修改代理模式或端口")
                    pool_id = str(body.get("pool_id") or "").strip()
                    rec = state.store.upsert(
                        slot_id=req_sid,
                        name=str(body.get("name") or ""),
                        mode=mode,
                        local_port=int(body.get("local_port") or state.store.next_free_port()),
                        expected_exit_ip=str(body.get("expected_exit_ip") or ""),
                        upstream_raw=up_raw,
                        tz=str(body.get("tz") or "America/Los_Angeles"),
                        lang=str(body.get("lang") or "en-US"),
                        keep_existing_secret=bool(body.get("keep_existing_secret")),
                        account_email=str(body.get("account_email") or "") if "account_email" in body else None,
                        expire_at=exp_at if (pool_id or "expire_at" in body) else None,
                        route_style=route_style,
                    )
                    slot_guard.provision_slot_files(rec, slots_dir=state.slots_dir)
                    if pool_id and body.get("consume_pool", True):
                        state.ip_pool.remove(pool_id)
                    if not had_slots:
                        config.save_prefs({"default_slot_id": rec["id"]}, path=state.prefs_json)
                    state.invalidate_fw_cache(rec["id"])
                    state.invalidate_slot_gate(rec["id"])
                    safe_rec = {k: v for k, v in rec.items() if k != "upstream_enc"}
                    self._send_json(200, {"ok": True, "slot": safe_rec})
                    return

                if path == "/api/slot/set_default":
                    sid = config.validate_slot_id(str(body.get("slot_id") or ""))
                    if not state.store.get(sid):
                        raise ValueError("未找到该槽位")
                    config.save_prefs({"default_slot_id": sid}, path=state.prefs_json)
                    self._send_json(200, {"ok": True, "default_slot_id": sid})
                    return

                if path == "/api/slot/refresh_quota":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    self._send_json(200, slot_account.refresh_slot_quota_live(slot, state.slots_dir))
                    return

                if path == "/api/slot/auto_fix":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    res = auto_fix_slot_issues(
                        state,
                        slot,
                        fix_firewall=bool(body.get("fix_firewall", False)),
                        fix_tz=bool(body.get("fix_tz", False)),
                        flush_dns=bool(body.get("flush_dns", True)),
                    )
                    self._send_json(200, {**res, "all_fixed": bool(res.get("ok")), "ok": True})
                    return

                if path == "/api/slot/open_folder":
                    archive_path = str(body.get("archive_path") or "").strip()
                    if archive_path:
                        if not (
                            _is_path_within(archive_path, config.DATA_ROOT)
                            or _is_path_within(archive_path, config.REPO_ROOT)
                            or _is_path_within(archive_path, state.slots_dir)
                        ):
                            raise ValueError("禁止打开 SBClaude 目录范围之外的任意路径")
                        open_target = os.path.dirname(archive_path) if os.path.isfile(archive_path) else archive_path
                        platform_util.open_folder_in_file_manager(open_target)
                        self._send_json(200, {"ok": True, "path": os.path.abspath(open_target)})
                        return

                    sid = config.validate_slot_id(str(body.get("slot_id") or ""))
                    paths = config.slot_paths(sid, state.slots_dir)
                    subdir = str(body.get("subdir") or "").strip()
                    sub_map = {
                        "": paths["root"],
                        "desktop": paths["desktop_dir"],
                        "desktop-data": paths["user_data_dir"],
                        "browser-data": paths["browser_data_dir"],
                        "profile": paths["profile_dir"],
                        "bin": paths["bin_dir"],
                    }
                    if subdir not in sub_map:
                        raise ValueError("不支持的子目录名称")
                    target_dir = sub_map[subdir]
                    os.makedirs(target_dir, exist_ok=True)
                    platform_util.open_folder_in_file_manager(target_dir)
                    self._send_json(200, {"ok": True, "path": target_dir})
                    return

                if path == "/api/disk/delete_upgrade_backups":
                    del_all = bool(body.get("delete_all") or body.get("delete_all_upgrade_backups"))
                    raw_paths = body.get("paths")
                    if not del_all and (not isinstance(raw_paths, list) or not raw_paths):
                        raise ValueError("请选择要删除的升级旧版备份目录")
                    res = slot_account.delete_upgrade_backups(
                        raw_paths if isinstance(raw_paths, list) else None,
                        slots_dir=state.slots_dir,
                        data_root=config.DATA_ROOT,
                        delete_all=del_all,
                        slots=state.store.list_slots(),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/disk/restore_upgrade_backup":
                    with state.lock:
                        if state.upgrade_state.get("running") or state.dl_state.get("running") or state.cli_dl_state.get("running"):
                            raise RuntimeError("当前有下载或升级任务正在进行中，请完成后再回滚旧版")
                    bpath = str(body.get("path") or "").strip()
                    if not bpath:
                        raise ValueError("请指定要回滚的升级旧版备份路径")
                    _, _, scope = slot_account._validate_upgrade_backup_path(bpath, state.slots_dir, config.DATA_ROOT)
                    op_lock = state.get_slot_probe_lock(scope) if scope != "global" else state.get_slot_probe_lock("__global_tpl__")
                    with op_lock:
                        res = slot_account.restore_upgrade_backup(
                            bpath,
                            slots_dir=state.slots_dir,
                            data_root=config.DATA_ROOT,
                        )
                        re_sid = str(res.get("slot_id") or "")
                        if re_sid:
                            state.invalidate_fw_cache(re_sid)
                            state.invalidate_slot_gate(re_sid)
                            if res.get("needs_firewall_refresh") and bool(body.get("apply_firewall", False)):
                                slot_obj = state.store.get(re_sid)
                                if slot_obj:
                                    _apply_slot_firewall(slot_obj, state.slots_dir, remove_only=False)
                                    state.invalidate_fw_cache(re_sid)
                                    res["firewall_refreshed"] = True
                    self._send_json(200, res)
                    return

                if path == "/api/slot/check":
                    sid = str(body.get("slot_id") or "")
                    slot = state.store.get(sid)
                    if not slot:
                        raise ValueError("未找到槽位")
                    all_slots = state.store.list_slots()
                    port = int(slot["local_port"])
                    with state.get_slot_probe_lock(sid):
                        temp_mh = temp_br = temp_th = None
                        if not slot_guard.is_local_port_open(port, timeout=0.35) and slot.get("mode") in ("mihomo", "bridge"):
                            paths = config.slot_paths(sid, state.slots_dir)
                            if slot["mode"] == "mihomo":
                                temp_mh = slot_mihomo.ManagedMihomoProcess(port, state.store.decrypt_upstream(slot), paths["mihomo_dir"])
                                temp_mh.start(wait_timeout=8.0)
                            else:
                                from slot_proxy import SlotProxyServer
                                temp_br = SlotProxyServer(port, state.store.decrypt_upstream(slot))
                                temp_th = threading.Thread(target=temp_br.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
                                temp_th.start()
                        prev_lk = slot_guard.get_lock_state(sid, state.slots_dir)
                        unlocked_attempt = bool(body.get("unlock") and prev_lk.get("locked"))
                        try:
                            # Fail-Closed: NEVER unlock before the 6-dim gate succeeds!
                            gate = slot_guard.run_six_dim_gate(
                                slot,
                                all_slots,
                                slots_dir=state.slots_dir,
                                require_firewall=True,
                                strict_mode=state.is_strict_mode(),
                                disable_cowork=state.is_disable_cowork(),
                                ignore_lock_state=unlocked_attempt,
                            )
                            if unlocked_attempt and gate.get("ok"):
                                slot_guard.set_lock_state(sid, False, "6 维复检全绿通过，已安全解锁", slots_dir=state.slots_dir)
                            with state.lock:
                                state.last_gates[sid] = gate
                            state.invalidate_fw_cache(sid)
                            self._send_json(200, {"ok": True, "gate": gate})
                        finally:
                            if temp_br is not None:
                                temp_br.shutdown_and_sever()
                            if temp_th is not None:
                                temp_th.join(timeout=2.0)
                            if temp_mh is not None:
                                temp_mh.stop()
                    return

                if path == "/api/slot/start":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    self._send_json(200, _start_slot_desktop(state, slot))
                    return

                if path == "/api/slot/stop":
                    sid = config.validate_slot_id(str(body.get("slot_id") or ""))
                    with state.lock:
                        state.starting_slots.pop(sid, None)
                    res = slot_watchdog.stop_slot_processes(sid, state.slots_dir)
                    self._send_json(200, res)
                    return

                if path == "/api/slot/launch_cli":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    with state.get_slot_probe_lock(slot["id"]):
                        res = slot_watchdog.launch_slot_cli_terminal(slot, str(body.get("cwd") or ""), slots_json=state.slots_json, slots_dir=state.slots_dir)
                    self._send_json(200, res)
                    return

                if path == "/api/slot/audit":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    with state.get_slot_probe_lock(slot["id"]):
                        rep = slot_audit.run_deep_audit(slot, state.store.list_slots(), slots_dir=state.slots_dir, store=state.store)
                    with state.lock:
                        state.last_audits[slot["id"]] = rep
                    self._send_json(200, {"ok": True, "audit": rep})
                    return

                if path == "/api/slot/firewall":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    res = _apply_slot_firewall(slot, state.slots_dir, remove_only=False)
                    state.invalidate_fw_cache(slot["id"])
                    state.invalidate_slot_gate(slot["id"])
                    self._send_json(200, res)
                    return

                if path == "/api/slot/firewall_remove":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    res = _apply_slot_firewall(slot, state.slots_dir, remove_only=True)
                    state.invalidate_fw_cache(slot["id"])
                    state.invalidate_slot_gate(slot["id"])
                    self._send_json(200, res)
                    return

                if path == "/api/slot/deliver_uri":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    self._send_json(200, slot_watchdog.deliver_claude_uri(slot, str(body.get("uri") or ""), state.slots_dir))
                    return

                if path == "/api/uri/pending_dispatch":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到目标槽位")
                    pid_req = str(body.get("pending_id") or "").strip()
                    auto_start = bool(body.get("auto_start"))
                    slot_watchdog._invalidate_proc_cache()
                    rt_now = slot_watchdog.is_slot_running(slot["id"], state.slots_dir)
                    if (not rt_now["running"]) and (not auto_start):
                        raise ValueError("该槽位桌面端尚未启动，请点击「过门禁启动并投递」或先启动桌面端")
                    pending = state.pop_pending_uri(expected_id=pid_req)
                    if not pending:
                        raise RuntimeError("待路由的 claude:// 回调已过期或已被处理，请回到指纹浏览器重新点击登录链接")
                    try:
                        if rt_now["running"]:
                            res = slot_watchdog.deliver_claude_uri(slot, pending["uri"], state.slots_dir)
                            res["message"] = f"已定向投递登录回调到槽位「{slot['name']}」 ✅"
                        else:
                            res = _start_slot_desktop(state, slot, uri_arg=pending["uri"])
                            res["message"] = f"槽位「{slot['name']}」已通过安全门禁启动并带入登录回调 ✅"
                    except Exception:
                        state.restore_pending_uri_if_valid(pending)
                        raise
                    self._send_json(200, res)
                    return

                if path == "/api/uri/pending_dismiss":
                    pid_req = str(body.get("pending_id") or "").strip()
                    cleared = state.dismiss_pending_uri(expected_id=pid_req)
                    self._send_json(200, {"ok": True, "cleared": cleared})
                    return

                if path == "/api/slot/open_browser":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    url = str(body.get("url") or slot_browser_fp.DEFAULT_CHECK_URL).strip() or slot_browser_fp.DEFAULT_CHECK_URL
                    bpref = body.get("browser_pref")
                    with state.get_slot_probe_lock(slot["id"]):
                        res = slot_watchdog.launch_slot_isolated_browser(
                            slot,
                            url=url,
                            slots_json=state.slots_json,
                            slots_dir=state.slots_dir,
                            browser_pref=str(bpref) if bpref else None,
                        )
                    self._send_json(200, res)
                    return

                if path == "/api/slot/fingerprint/update":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    geo = slot_guard.get_cached_geo(slot["expected_exit_ip"])
                    bpref = body.get("browser_pref")
                    fp_mode = body.get("fp_mode")
                    regen = bool(body.get("regenerate"))
                    fp = slot_browser_fp.ensure_slot_fingerprint(
                        slot,
                        state.slots_dir,
                        geo=geo,
                        force_new=regen,
                        browser_pref=str(bpref) if bpref else None,
                        fp_mode=str(fp_mode) if fp_mode else None,
                    )
                    msg = (
                        "已重新生成同系统自适应指纹 ✅"
                        if regen
                        else (f"已切换为「{fp['fp_mode_label']}」 ✅" if fp_mode else "已保存浏览器内核偏好 ✅")
                    )
                    self._send_json(200, {"ok": True, "fingerprint": fp, "message": msg})
                    return

                if path == "/api/slot/purity_check":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    with state.get_slot_probe_lock(slot["id"]):
                        res = slot_audit.run_slot_purity_check(slot, slots_dir=state.slots_dir, store=state.store)
                    with state.lock:
                        state.last_purities[slot["id"]] = res
                    self._send_json(200, res)
                    return

                if path == "/api/slot/swap_ip_retry":
                    sid = config.validate_slot_id(str(body.get("slot_id") or ""))
                    pool_id = str(body.get("pool_id") or "").strip()
                    if pool_id:
                        pool_item = state.ip_pool.get(pool_id)
                        if not pool_item:
                            raise ValueError(f"未找到备用静态住宅 IP: {pool_id}")
                        mode = str(pool_item.get("mode") or "mihomo")
                        up_raw = state.ip_pool.decrypt_upstream_raw(pool_item)
                        route_style = str(pool_item.get("route_style") or "self_hosted")
                        exp_at = str(body.get("expire_at") or pool_item.get("expire_at") or "")
                        new_exit_ip = str(body.get("expected_exit_ip") or pool_item.get("expected_exit_ip") or "")
                        new_tz = str(body.get("tz") or pool_item.get("tz") or "")
                    else:
                        mode, up_raw, route_style, exp_at = _resolve_upstream_from_body(state, body)
                        new_exit_ip = str(body.get("expected_exit_ip") or "").strip()
                        new_tz = str(body.get("tz") or "").strip()
                    if not new_exit_ip:
                        raise ValueError("请先实测新代理的出口公网 IP，或从备用 IP 池选择")
                    if route_style == "sub_direct":
                        if not bool(body.get("sub_direct_confirmed")):
                            raise ValueError("机场节点直连换 IP 必须先完成安全检测并勾选确认放行")
                        state.verify_sub_direct_probe(
                            str(body.get("sub_id") or ""),
                            str(body.get("relay_name") or ""),
                            new_exit_ip,
                        )
                    res = slot_watchdog.swap_unlogged_slot_ip_and_retry(
                        state.store,
                        sid,
                        mode=mode,
                        expected_exit_ip=new_exit_ip,
                        upstream_raw=up_raw,
                        tz=new_tz,
                        lang=str(body.get("lang") or ""),
                        expire_at=exp_at,
                        route_style=route_style,
                        slots_dir=state.slots_dir,
                        slots_json=state.slots_json,
                        relaunch=bool(body.get("relaunch", False)),
                    )
                    if pool_id and body.get("consume_pool", True):
                        state.ip_pool.remove(pool_id)
                    state.invalidate_fw_cache(sid)
                    state.invalidate_slot_gate(sid)
                    with state.lock:
                        state.last_purities.pop(sid, None)
                    self._send_json(200, res)
                    return

                if path == "/api/slot/fingerprint/reset":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    geo = slot_guard.get_cached_geo(slot["expected_exit_ip"])
                    res = slot_watchdog.reset_slot_fingerprint_browser(
                        slot,
                        slots_dir=state.slots_dir,
                        slots_json=state.slots_json,
                        geo=geo,
                        relaunch=bool(body.get("relaunch", False)),
                    )
                    self._send_json(200, res)
                    return

                if path == "/api/slot/open_adspower":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    exe = platform_util.find_adspower_exe()
                    proxy_str = f"http://127.0.0.1:{int(slot['local_port'])}"
                    if exe:
                        if platform_util.IS_WINDOWS:
                            subprocess.Popen([exe], creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
                        else:
                            subprocess.Popen(["open", exe])
                        self._send_json(200, {"ok": True, "launched": True, "proxy": proxy_str, "message": f"已打开 AdsPower，请将环境代理设为 {proxy_str}"})
                    else:
                        self._send_json(200, {"ok": True, "launched": False, "proxy": proxy_str, "message": f"未检测到 AdsPower，请将指纹浏览器代理手动设为 {proxy_str}"})
                    return

                if path == "/api/slot/reset":
                    sid = config.validate_slot_id(str(body.get("slot_id") or ""))
                    slot_watchdog.stop_slot_processes(sid, state.slots_dir)
                    res = slot_guard.archive_reset_slot(sid, state.slots_dir)
                    self._send_json(200, {"ok": True, **res})
                    return

                if path == "/api/slot/remove":
                    sid = config.validate_slot_id(str(body.get("slot_id") or ""))
                    slot_watchdog.stop_slot_processes(sid, state.slots_dir)
                    removed = state.store.remove(sid)
                    state.invalidate_fw_cache(sid)
                    self._send_json(200, {"ok": removed, "message": "已从配置列表移除（磁盘槽位目录已保留未删除）" if removed else "槽位不存在"})
                    return

                if path == "/api/emergency/kill_all":
                    killed_slots: list[str] = []
                    for s in state.store.list_slots():
                        slot_watchdog.stop_slot_processes(s["id"], state.slots_dir)
                        slot_guard.set_lock_state(s["id"], True, "用户触发紧急拉闸", slots_dir=state.slots_dir)
                        killed_slots.append(s["id"])
                    self._send_json(200, {"ok": True, "locked_slots": killed_slots})
                    return

                if path == "/api/routes/save":
                    mode, up_raw, route_style, exp_at = _resolve_upstream_from_body(state, body)
                    rec = state.ip_pool.upsert(
                        item_id=str(body.get("id") or ""),
                        label=str(body.get("label") or ""),
                        mode=mode,
                        expected_exit_ip=str(body.get("expected_exit_ip") or ""),
                        upstream_raw=up_raw,
                        expire_at=exp_at,
                        route_style=route_style,
                        tz=str(body.get("tz") or "America/Los_Angeles"),
                        keep_existing_secret=bool(body.get("keep_existing_secret")),
                    )
                    pub = {k: v for k, v in rec.items() if k != "upstream_enc"}
                    self._send_json(200, {"ok": True, "item": pub})
                    return

                if path == "/api/routes/probe":
                    pool_id = str(body.get("pool_id") or "").strip()
                    slot_id = str(body.get("slot_id") or "").strip()
                    if pool_id:
                        it = state.ip_pool.get(pool_id)
                        if not it:
                            raise ValueError("未找到该备用住宅 IP")
                        raw = state.ip_pool.decrypt_upstream_raw(it)
                        res = slot_guard.detect_mihomo_exit_ip(raw) if it.get("mode") == "mihomo" else slot_guard.detect_upstream_exit_ip(raw)
                        self._send_json(200, {"ok": bool(res.get("ok")), "pool_id": pool_id, "matched": res.get("ip") == it["expected_exit_ip"], **res})
                        return
                    if slot_id:
                        slot = state.store.get(slot_id)
                        if not slot:
                            raise ValueError("未找到槽位")
                        port = int(slot["local_port"])
                        with state.get_slot_probe_lock(slot["id"]):
                            if slot_guard.is_local_port_open(port, timeout=0.4):
                                res = slot_guard.probe_exit_ip_via_local_port(port)
                                if res.get("ok") and res.get("ip"):
                                    res["geo"] = slot_guard.fetch_exit_ip_geo(port, res["ip"])
                            else:
                                mode, raw, _ = _resolve_proxy_source(state, {"slot_id": slot_id})
                                if mode == "external":
                                    raise RuntimeError(f"外部端口 127.0.0.1:{port} 未监听")
                                res = slot_guard.detect_mihomo_exit_ip(raw) if mode == "mihomo" else slot_guard.detect_upstream_exit_ip(raw)
                        self._send_json(200, {"ok": bool(res.get("ok")), "slot_id": slot_id, "matched": res.get("ip") == slot["expected_exit_ip"], **res})
                        return
                    raise ValueError("请指定 pool_id 或 slot_id")

                if path == "/api/routes/probe_all":
                    items = state.ip_pool.list_items()
                    def _probe_one(it: dict) -> dict:
                        try:
                            raw = state.ip_pool.decrypt_upstream_raw(it)
                            res = slot_guard.detect_mihomo_exit_ip(raw) if it.get("mode") == "mihomo" else slot_guard.detect_upstream_exit_ip(raw)
                            return {
                                "id": it["id"],
                                "label": it["label"],
                                "expected_exit_ip": it["expected_exit_ip"],
                                "probe_ok": bool(res.get("ok")),
                                "matched": bool(res.get("ok")) and res.get("ip") == it["expected_exit_ip"],
                                "ip": res.get("ip") or "",
                                "ms": int(res.get("ms") or 0),
                                "purity_label": ((res.get("geo") or {}).get("purity_label") or ""),
                                "error": str(res.get("error") or ""),
                            }
                        except Exception as exc:
                            return {
                                "id": it["id"],
                                "label": it["label"],
                                "expected_exit_ip": it["expected_exit_ip"],
                                "probe_ok": False,
                                "matched": False,
                                "ip": "",
                                "ms": 0,
                                "purity_label": "",
                                "error": str(exc),
                            }
                    results: list[dict] = []
                    if items:
                        with ThreadPoolExecutor(max_workers=min(3, len(items))) as ex:
                            results = list(ex.map(_probe_one, items))
                    passed = sum(1 for r in results if r["matched"])
                    self._send_json(200, {
                        "ok": True,
                        "total": len(results),
                        "passed": passed,
                        "failed": len(results) - passed,
                        "results": results,
                    })
                    return

                if path == "/api/routes/remove":
                    iid = str(body.get("id") or "").strip()
                    ok = state.ip_pool.remove(iid)
                    self._send_json(200, {"ok": ok, "message": "已移出备用静态住宅 IP 池" if ok else "未找到该备用项"})
                    return

                if path == "/api/subs/add":
                    sub = state.sub_store.add_subscription(
                        name=str(body.get("name") or ""),
                        url=str(body.get("url") or ""),
                        raw_yaml=str(body.get("raw_yaml") or ""),
                    )
                    self._send_json(200, {"ok": True, "subscription": sub})
                    return

                if path == "/api/subs/refresh":
                    sub = state.sub_store.refresh_subscription(str(body.get("sub_id") or ""))
                    self._send_json(200, {"ok": True, "subscription": sub})
                    return

                if path == "/api/subs/test_latency":
                    res = state.sub_store.test_subscription_latencies(str(body.get("sub_id") or ""))
                    self._send_json(200, res)
                    return

                if path == "/api/subs/set_active":
                    ok = state.sub_store.set_active(str(body.get("sub_id") or ""))
                    self._send_json(200, {"ok": ok})
                    return

                if path == "/api/subs/remove":
                    ok = state.sub_store.remove(str(body.get("sub_id") or ""))
                    self._send_json(200, {"ok": ok})
                    return

                if path == "/api/env/sync_tz":
                    target_tz = str(body.get("target_tz") or "").strip()
                    platform_util.resolve_target_os_tz(target_tz)
                    cur_prefs = config.load_prefs(state.prefs_json)
                    cur_os = platform_util.get_os_timezone_and_region()
                    res = platform_util.apply_os_timezone(target_tz)
                    if not cur_prefs.get("original_os_tz") and cur_os.get("tz"):
                        config.save_prefs({"original_os_tz": cur_os["tz"]}, path=state.prefs_json)
                    with state.lock:
                        state.env_cache = (0.0, {})
                    self._send_json(200, res)
                    return

                if path == "/api/env/restore_tz":
                    orig = str(config.load_prefs(state.prefs_json).get("original_os_tz") or "").strip()
                    if not orig:
                        raise ValueError("未找到已备份的原系统时区记录")
                    res = platform_util.apply_os_timezone(orig)
                    with state.lock:
                        state.env_cache = (0.0, {})
                    self._send_json(200, res)
                    return

                if path == "/api/env/flush_dns":
                    res = platform_util.flush_dns_cache()
                    self._send_json(200, res)
                    return

                if path == "/api/env/open_data_dir":
                    os.makedirs(config.DATA_ROOT, exist_ok=True)
                    platform_util.open_folder_in_file_manager(config.DATA_ROOT)
                    self._send_json(200, {"ok": True, "path": config.DATA_ROOT})
                    return

                if path == "/api/template/download":
                    with state.lock:
                        if state.dl_state.get("running") or state.upgrade_state.get("running"):
                            raise RuntimeError("桌面端模板正在下载或安全升级中，请稍候")
                    mode, up_raw, ext_port = _resolve_proxy_source(state, body)
                    with state.lock:
                        state.dl_state = {"running": True, "stage": "starting", "message": "准备下载官方桌面模板...", "percent": 1, "version": "", "ok": None}

                    def _bg_dl():
                        last_ver = [""]
                        def _cb(ev: dict):
                            if ev.get("version"):
                                last_ver[0] = str(ev["version"])
                            if ev.get("stage") == "done":
                                # Hold `done` until per-slot provisioning finishes (prevents concurrent copy race)
                                with state.lock:
                                    state.dl_state = {
                                        "running": True,
                                        "stage": "syncing",
                                        "message": "模板下载验签完成，正在同步到各账号槽位...",
                                        "percent": 96,
                                        "version": last_ver[0],
                                        "ok": None,
                                    }
                                return
                            with state.lock:
                                state.dl_state = {"running": ev["stage"] not in ("done", "error"), **ev}
                        try:
                            dl_r = template_downloader.download_official_template(mode=mode, upstream_raw=up_raw, external_port=ext_port, progress_cb=_cb)
                            for s in state.store.list_slots():
                                p = config.slot_paths(s["id"], state.slots_dir)
                                if not os.path.exists(p["exe_path"]):
                                    slot_guard.provision_slot_files(s, slots_dir=state.slots_dir)
                            state.invalidate_fw_cache()
                            state.invalidate_slot_gate()
                            ver_fin = str(dl_r.get("version") or last_ver[0])
                            with state.lock:
                                state.dl_state = {
                                    "running": False,
                                    "stage": "done",
                                    "message": f"官方桌面端模板 v{ver_fin} 已就绪并同步到全部槽位",
                                    "percent": 100,
                                    "version": ver_fin,
                                    "ok": True,
                                }
                        except Exception as exc:
                            with state.lock:
                                state.dl_state = {"running": False, "stage": "error", "message": str(exc), "percent": 100, "version": "", "ok": False}

                    threading.Thread(target=_bg_dl, daemon=True).start()
                    self._send_json(200, {"ok": True, "started": True})
                    return

                if path == "/api/template/check_update":
                    mode, up_raw, ext_port = _resolve_proxy_source(state, body)
                    res = template_downloader.check_latest_template_version(mode=mode, upstream_raw=up_raw, external_port=ext_port)
                    self._send_json(200, res)
                    return

                if path == "/api/slot/rebuild":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    slot_watchdog.stop_slot_processes(slot["id"], state.slots_dir)
                    res = slot_guard.rebuild_slot_desktop(slot, slots_dir=state.slots_dir)
                    state.invalidate_fw_cache(slot["id"])
                    state.invalidate_slot_gate(slot["id"])
                    self._send_json(200, {"ok": True, **res})
                    return

                if path == "/api/cli/download":
                    with state.lock:
                        if state.cli_dl_state.get("running") or state.upgrade_state.get("running"):
                            raise RuntimeError("CLI 模板正在下载或安全升级中，请稍候")
                    mode, up_raw, ext_port = _resolve_proxy_source(state, body)
                    with state.lock:
                        state.cli_dl_state = {"running": True, "stage": "starting", "message": "准备下载官方 Claude Code CLI...", "percent": 1, "version": "", "ok": None}

                    def _bg_cli():
                        last_ver = [""]
                        def _cb(ev: dict):
                            if ev.get("version"):
                                last_ver[0] = str(ev["version"])
                            if ev.get("stage") == "done":
                                with state.lock:
                                    state.cli_dl_state = {
                                        "running": True,
                                        "stage": "syncing",
                                        "message": "CLI 下载验签完成，正在同步到各账号槽位...",
                                        "percent": 96,
                                        "version": last_ver[0],
                                        "ok": None,
                                    }
                                return
                            with state.lock:
                                state.cli_dl_state = {"running": ev["stage"] not in ("done", "error"), **ev}
                        try:
                            cli_r = template_downloader.download_official_cli_template(mode=mode, upstream_raw=up_raw, external_port=ext_port, progress_cb=_cb)
                            for s in state.store.list_slots():
                                try:
                                    slot_guard.provision_slot_cli(s, slots_dir=state.slots_dir, force=False)
                                except Exception:
                                    pass
                            state.invalidate_fw_cache()
                            state.invalidate_slot_gate()
                            ver_fin = str(cli_r.get("version") or last_ver[0])
                            with state.lock:
                                state.cli_dl_state = {
                                    "running": False,
                                    "stage": "done",
                                    "message": f"官方 Claude Code CLI v{ver_fin} 已就绪并同步到全部槽位",
                                    "percent": 100,
                                    "version": ver_fin,
                                    "ok": True,
                                }
                        except Exception as exc:
                            with state.lock:
                                state.cli_dl_state = {"running": False, "stage": "error", "message": str(exc), "percent": 100, "version": "", "ok": False}

                    threading.Thread(target=_bg_cli, daemon=True).start()
                    self._send_json(200, {"ok": True, "started": True})
                    return

                if path == "/api/slot/sync_cli":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    slot_watchdog.stop_slot_processes(slot["id"], state.slots_dir)
                    res = slot_guard.provision_slot_cli(slot, slots_dir=state.slots_dir, force=True)
                    state.invalidate_fw_cache(slot["id"])
                    state.invalidate_slot_gate(slot["id"])
                    self._send_json(200, {"ok": True, **res})
                    return

                if path == "/api/env/archive_residue":
                    req_paths = body.get("paths") or []
                    if not isinstance(req_paths, list):
                        raise ValueError("paths 参数无效")
                    scan = env_cleaner.scan_legacy_residue(check_system=False)
                    allowed = {os.path.normcase(os.path.abspath(it["path"])) for it in scan["items"]} | {
                        os.path.normcase(os.path.abspath(p)) for p in env_cleaner._find_unshielded_global_claude_bins()
                    }
                    safe_paths = [p for p in req_paths if isinstance(p, str) and os.path.normcase(os.path.abspath(p)) in allowed]
                    if not safe_paths:
                        raise ValueError("未选中有效的旧 Claude 残留路径")
                    res = env_cleaner.archive_legacy_residue(safe_paths)
                    with state.lock:
                        state.env_cache = (0.0, {})
                    moved_cnt = len(res.get("moved") or [])
                    errs = res.get("errors") or []
                    if moved_cnt == 0 and errs:
                        self._send_json(400, {**res, "ok": False, "error": f"未能归档所选残留：{errs[0]}"})
                        return
                    self._send_json(200, {**res, "all_moved": bool(res.get("ok")), "ok": True})
                    return

                if path == "/api/env/create_shortcuts":
                    takeover = bool(body.get("takeover_unprotected"))
                    if platform_util.IS_WINDOWS:
                        cmd = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", config.WIN_SHORTCUT_SCRIPT]
                        if config.IS_FROZEN:
                            cmd.extend(["-AppExe", sys.executable, "-DataRoot", config.DATA_ROOT])
                        if takeover:
                            cmd.append("-TakeoverUnprotected")
                        res = platform_util.run_quiet(cmd, timeout=20)
                        if res.returncode != 0:
                            raise RuntimeError(f"创建桌面快捷方式失败: {(res.stderr or res.stdout).strip()}")
                        self._send_json(200, {"ok": True, "output": res.stdout.strip()})
                    elif platform_util.IS_MACOS:
                        mac_cmd = ["bash", config.MAC_APP_SCRIPT]
                        if config.IS_FROZEN:
                            mac_cmd.extend(["--app-exe", sys.executable, "--data-root", config.DATA_ROOT])
                        res = platform_util.run_quiet(mac_cmd, timeout=25)
                        if res.returncode != 0:
                            raise RuntimeError(f"创建 macOS 启动器 .app 失败: {(res.stderr or res.stdout).strip()}")
                        self._send_json(200, {"ok": True, "output": res.stdout.strip()})
                    else:
                        raise RuntimeError("当前操作系统不支持自动创建桌面快捷方式")
                    return

                if path == "/api/env/bind_uri":
                    ok, msg = slot_watchdog.bind_claude_uri_to_default_slot()
                    if not ok:
                        raise RuntimeError(msg)
                    self._send_json(200, {"ok": True, "binding": msg})
                    return

                self._send_json(404, {"ok": False, "error": "Not found"})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="SBClaude Web Protection Workbench")
    parser.add_argument("--host", default=config.PANEL_HOST)
    parser.add_argument("--port", type=int, default=config.PANEL_PORT)
    parser.add_argument("--slots-json", default=config.SLOTS_JSON)
    parser.add_argument("--slots-dir", default=config.SLOTS_DIR)
    parser.add_argument("--no-browser", action="store_true", help="Run silently without opening app window")
    parser.add_argument("--browser", action="store_true", help="Open directly in default web browser tab (Lite Web Edition)")
    parser.add_argument("--no-bg-audit", action="store_true", help="Disable background hunter & 30-min audit threads")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}/"
    if slot_guard.is_local_port_open(args.port, host=args.host, timeout=0.35):
        is_sbclaude = False
        try:
            import http.client
            c = http.client.HTTPConnection(args.host, args.port, timeout=1.5)
            c.request("GET", "/api/health")
            r = c.getresponse()
            if r.status == 200:
                is_sbclaude = json.loads(r.read(512).decode("utf-8", errors="ignore")).get("app") == "SBClaude"
            c.close()
        except Exception:
            pass
        if is_sbclaude:
            if not args.no_browser:
                platform_util.open_app_window(url, prefer_browser=bool(args.browser))
            return 0
        msg = f"端口 {args.host}:{args.port} 已被其他程序占用，请关闭占用程序或使用 --port 指定其他端口启动 SBClaude。"
        if not args.no_browser and platform_util.IS_WINDOWS:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, msg, "SBClaude 端口冲突", 0x10)
        else:
            sys.stderr.write(msg + "\n")
        return 1

    state = PanelState(args.slots_json, args.slots_dir, args.port)
    if not args.no_bg_audit:
        threading.Thread(target=_rogue_hunter_loop, args=(state,), daemon=True).start()
        threading.Thread(target=_periodic_audit_loop, args=(state,), daemon=True).start()

    server = _DaemonThreadingHTTPServer((args.host, args.port), make_handler(state))
    if not args.no_browser:
        threading.Timer(0.4, lambda: platform_util.open_app_window(url, prefer_browser=bool(args.browser))).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        state.stop_bg.set()
        server.server_close()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as _fatal:
        _crash_log = os.path.join(config.REPO_ROOT, "panel-crash.log")
        try:
            with open(_crash_log, "a", encoding="utf-8") as _f:
                _f.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] FATAL:\n{traceback.format_exc()}\n")
        except OSError:
            pass
        _msg = f"SBClaude 保护台启动异常：{_fatal}\n\n详细日志已写入：{_crash_log}"
        if platform_util.IS_WINDOWS and "--no-browser" not in sys.argv:
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(None, _msg, "SBClaude 启动异常", 0x10)
            except Exception:
                pass
        elif platform_util.IS_MACOS and "--no-browser" not in sys.argv:
            try:
                platform_util.run_quiet([
                    "osascript",
                    "-e", "on run argv",
                    "-e", 'display dialog (item 1 of argv) buttons {"好"} default button 1 with icon stop with title "SBClaude 启动异常"',
                    "-e", "end run",
                    "--", str(_fatal),
                ], timeout=6)
            except Exception:
                pass
        sys.stderr.write(_msg + "\n")
        sys.exit(1)
