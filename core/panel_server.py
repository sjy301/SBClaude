"""SBClaude standalone local web protection dashboard & API server (127.0.0.1:18865).

Cross-platform (Windows + macOS), zero external dependencies, single-instance
app-window launch, 6-dim Fail-Closed control, 11-item periodic deep leak audit,
environment cleanup & shortcut takeover, paid Claude Code CLI support, and autostart toggle.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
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
    sys.stderr.write(_msg + "\n")
    sys.exit(1)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import env_cleaner
import platform_util
import slot_audit
import slot_guard
import slot_mihomo
import slot_watchdog
import template_downloader


class PanelState:
    def __init__(self, slots_json: str, slots_dir: str, port: int):
        self.slots_json = slots_json
        self.slots_dir = slots_dir
        self.prefs_json = os.path.join(os.path.dirname(os.path.abspath(slots_json)), "app_prefs.json")
        self.port = int(port)
        self.store = config.SlotStore(slots_json)
        self.lock = threading.Lock()
        self.last_gates: dict[str, dict] = {}
        self.last_audits: dict[str, dict] = {}
        self.fw_cache: dict[str, tuple[float, dict]] = {}
        self.fw_ttl = 20.0
        self.env_cache: tuple[float, dict] = (0.0, {})
        self.dl_state: dict = {"running": False, "stage": "idle", "message": "", "percent": 0, "version": "", "ok": None}
        self.cli_dl_state: dict = {"running": False, "stage": "idle", "message": "", "percent": 0, "version": "", "ok": None}
        self.upgrade_state: dict = {"running": False, "stage": "idle", "message": "", "percent": 0, "ok": None}
        self.stop_bg = threading.Event()

    def is_strict_mode(self) -> bool:
        return bool(config.load_prefs(self.prefs_json).get("strict_mode"))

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
    with state.lock:
        last_gate = state.last_gates.get(sid)
        last_audit = state.last_audits.get(sid)
    return {
        "id": sid,
        "name": slot["name"],
        "mode": slot.get("mode", "mihomo"),
        "local_port": port,
        "expected_exit_ip": slot["expected_exit_ip"],
        "upstream_display": slot.get("upstream_display", ""),
        "tz": slot.get("tz", "America/Los_Angeles"),
        "lang": slot.get("lang", "en-US"),
        "is_default": sid == default_slot_id,
        "exe_name": paths["exe_name"],
        "exe_ready": os.path.exists(paths["exe_path"]),
        "cli_exe_name": paths["cli_exe_name"],
        "cli_ready": os.path.isfile(paths["cli_exe_path"]),
        "launch_cli_script": paths["launch_cli_script"],
        "runtime": rt,
        "port_alive": port_alive,
        "firewall": fw,
        "lock_state": lk,
        "logged_in": login,
        "geo": geo,
        "tz_check": tz_cmp,
        "cnt_48h": cnt_48h,
        "last_gate": last_gate,
        "last_audit": last_audit,
        "logs": _read_tail_logs(sid, state.slots_dir, 60),
    }


def _redact_public_ips(text: str) -> str:
    """Mask all non-loopback public IPv4 addresses in diagnostic reports to prevent accidental leaks in GitHub Issues."""
    def _sub(m: re.Match) -> str:
        ip = m.group(0)
        if ip.startswith(("127.", "0.0.0.", "10.", "192.168.", "169.254.")):
            return ip
        return "[REDACTED_IP]" if config.is_public_ipv4(ip) else ip
    return re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", _sub, str(text or ""))


def build_sanitized_diagnostic_report(state: PanelState, slot_id: str = "") -> str:
    """Generate a privacy-safe Markdown diagnostic bundle for GitHub Issue troubleshooting."""
    ov = build_overview(state)
    slots = ov.get("slots") or []
    slot = next((s for s in slots if s["id"] == slot_id), slots[0] if slots else None)
    lines = [
        "### SBClaude 脱敏诊断报告（已自动打码全部公网 IP，不含任何代理密码）",
        f"- **OS / Platform**: `{ov['platform']}` (`{sys.platform}`)",
        f"- **Python**: `{sys.version.split()[0]}`",
        f"- **Mihomo 就绪**: `{ov['mihomo_ready']}` | **严格模式**: `{ov['strict_mode']}` | **开机自启**: `{ov['autostart_enabled']}`",
        f"- **桌面模板**: `ready={ov['template']['ready']} ver={ov['template']['version'] or 'N/A'}` | **CLI 模板**: `ready={ov['cli_template']['ready']} ver={ov['cli_template']['version'] or 'N/A'}`",
        f"- **系统旧残留数**: `{len((ov.get('env_quick') or {}).get('residue', {}).get('items', []))}` | **OS 时区**: `{(ov.get('env_quick') or {}).get('os_tz', {}).get('tz', '')}`",
    ]
    if slot:
        lines.extend([
            "",
            f"#### 槽位 `{slot['id']}` 状态",
            f"- **模式/端口**: `{slot['mode']}` / `127.0.0.1:{slot['local_port']}` | **运行中**: `{slot['runtime']['any_running']}` | **拉闸**: `{slot['lock_state']['locked']}`",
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

    return {
        "ok": True,
        "platform": "windows" if platform_util.IS_WINDOWS else ("macos" if platform_util.IS_MACOS else sys.platform),
        "repo_root": config.REPO_ROOT,
        "panel_url": f"http://{config.PANEL_HOST}:{state.port}/",
        "autostart_enabled": platform_util.get_autostart_enabled(),
        "strict_mode": state.is_strict_mode(),
        "default_slot_id": default_id,
        "next_free_port": state.store.next_free_port(),
        "adspower_ready": bool(platform_util.find_adspower_exe()),
        "chromium_ready": bool(platform_util.find_chromium_browser_exe()),
        "original_os_tz": str(config.load_prefs(state.prefs_json).get("original_os_tz") or ""),
        "mihomo_ready": os.path.isfile(slot_mihomo.CG_MIHOMO_EXE) or bool(slot_mihomo.find_source_mihomo()),
        "template": template_downloader.get_template_info(),
        "cli_template": template_downloader.get_cli_template_info(),
        "download_state": dl_st,
        "cli_download_state": cli_dl_st,
        "upgrade_state": upg_st,
        "env_quick": env_quick,
        "slots": items,
    }


def _apply_slot_firewall(slot: dict, slots_dir: str) -> dict:
    sid = slot["id"]
    port = int(slot["local_port"])
    slot_watchdog.stop_slot_processes(sid, slots_dir)

    if platform_util.IS_WINDOWS:
        ps_script = config.WIN_FW_SCRIPT
        if not os.path.isfile(ps_script):
            raise FileNotFoundError(f"防火墙脚本缺失: {ps_script}")
        arg_list = f'-NoProfile -ExecutionPolicy Bypass -File "{ps_script}" -SlotId "{sid}" -AllowedPort {port} -SlotsDir "{slots_dir}"'
        safe_args = arg_list.replace("'", "''")
        ps_elev = f"$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '{safe_args}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
        res = platform_util.run_quiet(["powershell.exe", "-NoProfile", "-Command", ps_elev], timeout=60)
        fw = slot_guard.check_slot_firewall(sid, port, slots_dir)
        slot_guard.append_slot_log(sid, f"[Firewall] UAC 施加死锁结束 rc={res.returncode} | {fw['summary']}", "OK" if fw["ok"] else "WARN", slots_dir)
        if not fw["ok"]:
            raise RuntimeError(f"防火墙校验未全部通过（请确认已允许管理员 UAC 弹窗）: {fw['summary']}")
        return {"ok": True, "firewall": fw}

    cmd = f'sudo bash "{config.MAC_PF_SCRIPT}" "{sid}" {port}'
    return {
        "ok": True,
        "manual_cmd": cmd,
        "message": f"macOS 进程代理已强锁；如需额外启用系统级 PF 锚点，请在终端运行：\n{cmd}",
        "firewall": slot_guard.check_slot_firewall(sid, port, slots_dir),
    }


def _start_slot_desktop(state: PanelState, slot: dict) -> dict:
    sid = slot["id"]
    rt = slot_watchdog.is_slot_running(sid, state.slots_dir)
    if rt["running"]:
        slot_watchdog.focus_slot_window(sid, state.slots_dir)
        return {"ok": True, "focused": True, "message": "桌面端已在运行，已切回前台窗口"}

    paths = config.slot_paths(sid, state.slots_dir)
    if not os.path.exists(paths["exe_path"]):
        raise RuntimeError("请先在上方点击「⬇️ 下载官方桌面模板」，再同步并启动本槽位")
    fw = slot_guard.check_slot_firewall(sid, int(slot["local_port"]), state.slots_dir)
    if not fw["ok"]:
        raise RuntimeError(f"Fail-Closed 拦截：请先点击「🧱 施加防火墙死锁」（{fw['summary']}）")
    lk = slot_guard.get_lock_state(sid, state.slots_dir)
    if lk["locked"]:
        raise RuntimeError(f"Fail-Closed 拦截：槽位已拉闸锁定（{lk['reason']}），请先点击「复检并解锁」")

    runner = platform_util.get_pythonw_exe()
    wd_script = os.path.join(config.CORE_DIR, "slot_watchdog.py")
    kwargs: dict = {"cwd": config.REPO_ROOT}
    if platform_util.IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(
        [runner, wd_script, "--slot", sid, "--slots-json", state.slots_json, "--slots-dir", state.slots_dir],
        **kwargs,
    )
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            logs = _read_tail_logs(sid, state.slots_dir, 6)
            last_err = next((x for x in reversed(logs) if "[ERROR]" in x), logs[-1] if logs else f"退出码 {rc}")
            raise RuntimeError(f"启动门禁拦截：{last_err}")
        if slot_watchdog.is_slot_running(sid, state.slots_dir)["running"]:
            return {"ok": True, "message": f"槽位 {sid} 已通过 6 维门禁并受保护启动"}
        time.sleep(0.35)
    return {"ok": True, "message": "守护进程正在完成出口体检并启动窗口，请稍候 2 秒"}


def _rogue_hunter_loop(state: PanelState) -> None:
    """Ensure no SBClaude slot binary runs without an active watchdog or while locked."""
    while not state.stop_bg.wait(3.0):
        try:
            for slot in state.store.list_slots():
                sid = slot["id"]
                rt = slot_watchdog.is_slot_running(sid, state.slots_dir)
                if not (rt["app_pids"] or rt["cli_pids"]):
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


def make_handler(state: PanelState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def _check_origin(self) -> bool:
            origin = self.headers.get("Origin")
            if not origin:
                return True
            parsed = urllib.parse.urlsplit(origin)
            return parsed.hostname in ("127.0.0.1", "localhost")

        def _send_json(self, code: int, data: dict) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > 262144:
                raise ValueError("请求体过大")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                if path == "/":
                    self._send_bytes(200, DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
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
                if path == "/api/health":
                    self._send_json(200, {"ok": True, "app": "SBClaude", "pid": os.getpid(), "port": state.port})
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
                    self._send_json(200, slot_audit.query_slot_live_connections(sid, int(slot["local_port"]), state.slots_dir))
                    return
                if path == "/api/env/scan":
                    sid = (qs.get("slot_id") or [""])[0]
                    slot = state.store.get(sid) if sid else state.store.get_default_slot(prefs_path=state.prefs_json)
                    residue = env_cleaner.scan_legacy_residue(check_system=True)
                    os_tz = platform_util.get_os_timezone_and_region()
                    exit_geo = slot_guard.get_cached_geo(slot["expected_exit_ip"]) if slot else None
                    tz_cmp = platform_util.compare_os_tz_with_exit_geo(os_tz, exit_geo)
                    uri_reg = slot_watchdog.read_claude_uri_reg() if platform_util.IS_WINDOWS else ""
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
            if not self._check_origin():
                self._send_json(403, {"ok": False, "error": "Forbidden cross-origin request"})
                return
            path = urllib.parse.urlsplit(self.path).path
            try:
                body = self._read_json()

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

                if path == "/api/upgrade/safe":
                    with state.lock:
                        if state.upgrade_state.get("running") or state.dl_state.get("running") or state.cli_dl_state.get("running"):
                            raise RuntimeError("已有升级或下载任务在进行中，请稍候")
                    mode, up_raw, ext_port = _resolve_proxy_source(state, body)
                    target_sid = str(body.get("slot_id") or "").strip()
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
                            all_synced = all(os.path.exists(config.slot_paths(s["id"], state.slots_dir)["exe_path"]) for s in slots_to_sync)
                            if (not chk.get("update_available")) and (not include_cli) and (not body.get("force")) and all_synced:
                                _set_u("done", f"当前已是官方最新版 v{chk['latest_version']}，无需停机升级 ✅", 100, ok=True)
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
                                _set_u("syncing", f"正在停机并同步槽位 {sid_i} 二进制副本...", 82 + idx * 3)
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
                    mode = str(body.get("mode") or "mihomo").strip().lower()
                    if mode == "mihomo":
                        res = slot_guard.detect_mihomo_exit_ip(str(body.get("upstream_raw") or ""))
                    elif mode == "bridge":
                        res = slot_guard.detect_upstream_exit_ip(str(body.get("upstream_raw") or ""))
                    elif mode == "external":
                        p = config.validate_local_port(int(body.get("local_port") or 0))
                        res = slot_guard.probe_exit_ip_via_local_port(p)
                        if res.get("ok") and res.get("ip"):
                            res["geo"] = slot_guard.fetch_exit_ip_geo(p, res["ip"])
                    else:
                        raise ValueError("不支持的代理模式")
                    if not res.get("ok"):
                        raise RuntimeError(res.get("error") or "出口探测失败")
                    self._send_json(200, res)
                    return

                if path == "/api/slot/save":
                    had_slots = len(state.store.list_slots()) > 0
                    req_sid = config.validate_slot_id(str(body.get("id") or ""))
                    prev_slot = state.store.get(req_sid)
                    if prev_slot and slot_watchdog.is_slot_running(req_sid, state.slots_dir)["any_running"]:
                        req_port = int(body.get("local_port") or prev_slot["local_port"])
                        req_mode = str(body.get("mode") or prev_slot["mode"]).strip().lower()
                        if req_port != int(prev_slot["local_port"]) or req_mode != str(prev_slot["mode"]).lower():
                            raise RuntimeError("槽位正在运行中，请先点击「停止本槽位」后再修改代理模式或端口")
                    rec = state.store.upsert(
                        slot_id=str(body.get("id") or ""),
                        name=str(body.get("name") or ""),
                        mode=str(body.get("mode") or "mihomo"),
                        local_port=int(body.get("local_port") or state.store.next_free_port()),
                        expected_exit_ip=str(body.get("expected_exit_ip") or ""),
                        upstream_raw=str(body.get("upstream_raw") or ""),
                        tz=str(body.get("tz") or "America/Los_Angeles"),
                        lang=str(body.get("lang") or "en-US"),
                        keep_existing_secret=bool(body.get("keep_existing_secret")),
                    )
                    slot_guard.provision_slot_files(rec, slots_dir=state.slots_dir)
                    if not had_slots:
                        config.save_prefs({"default_slot_id": rec["id"]}, path=state.prefs_json)
                    state.invalidate_fw_cache(rec["id"])
                    self._send_json(200, {"ok": True, "slot": rec})
                    return

                if path == "/api/slot/set_default":
                    sid = config.validate_slot_id(str(body.get("slot_id") or ""))
                    if not state.store.get(sid):
                        raise ValueError("未找到该槽位")
                    config.save_prefs({"default_slot_id": sid}, path=state.prefs_json)
                    self._send_json(200, {"ok": True, "default_slot_id": sid})
                    return

                if path == "/api/slot/check":
                    sid = str(body.get("slot_id") or "")
                    slot = state.store.get(sid)
                    if not slot:
                        raise ValueError("未找到槽位")
                    all_slots = state.store.list_slots()
                    # Spin up ephemeral proxy if slot isn't currently listening so check can measure real exit IP
                    temp_mh = temp_br = temp_th = None
                    port = int(slot["local_port"])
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
                    try:
                        if body.get("unlock"):
                            slot_guard.set_lock_state(sid, False, "用户复检请求解锁", slots_dir=state.slots_dir)
                        gate = slot_guard.run_six_dim_gate(slot, all_slots, slots_dir=state.slots_dir, require_firewall=True, strict_mode=state.is_strict_mode())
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
                    res = slot_watchdog.stop_slot_processes(sid, state.slots_dir)
                    self._send_json(200, res)
                    return

                if path == "/api/slot/launch_cli":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    res = slot_watchdog.launch_slot_cli_terminal(slot, str(body.get("cwd") or ""), slots_json=state.slots_json, slots_dir=state.slots_dir)
                    self._send_json(200, res)
                    return

                if path == "/api/slot/audit":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    rep = slot_audit.run_deep_audit(slot, state.store.list_slots(), slots_dir=state.slots_dir, store=state.store)
                    with state.lock:
                        state.last_audits[slot["id"]] = rep
                    self._send_json(200, {"ok": True, "audit": rep})
                    return

                if path == "/api/slot/firewall":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    res = _apply_slot_firewall(slot, state.slots_dir)
                    state.invalidate_fw_cache(slot["id"])
                    self._send_json(200, res)
                    return

                if path == "/api/slot/deliver_uri":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    self._send_json(200, slot_watchdog.deliver_claude_uri(slot, str(body.get("uri") or ""), state.slots_dir))
                    return

                if path == "/api/slot/open_browser":
                    slot = state.store.get(str(body.get("slot_id") or ""))
                    if not slot:
                        raise ValueError("未找到槽位")
                    url = str(body.get("url") or "https://claude.ai").strip() or "https://claude.ai"
                    res = slot_watchdog.launch_slot_isolated_browser(slot, url=url, slots_json=state.slots_json, slots_dir=state.slots_dir)
                    self._send_json(200, res)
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

                if path == "/api/template/download":
                    with state.lock:
                        if state.dl_state.get("running"):
                            raise RuntimeError("桌面端模板正在下载中，请稍候")
                    mode, up_raw, ext_port = _resolve_proxy_source(state, body)
                    with state.lock:
                        state.dl_state = {"running": True, "stage": "starting", "message": "准备下载官方桌面模板...", "percent": 1, "version": "", "ok": None}

                    def _bg_dl():
                        def _cb(ev: dict):
                            with state.lock:
                                state.dl_state = {"running": ev["stage"] not in ("done", "error"), **ev}
                        try:
                            template_downloader.download_official_template(mode=mode, upstream_raw=up_raw, external_port=ext_port, progress_cb=_cb)
                            for s in state.store.list_slots():
                                p = config.slot_paths(s["id"], state.slots_dir)
                                if not os.path.exists(p["exe_path"]):
                                    slot_guard.provision_slot_files(s, slots_dir=state.slots_dir)
                            state.invalidate_fw_cache()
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
                    self._send_json(200, {"ok": True, **res})
                    return

                if path == "/api/cli/download":
                    with state.lock:
                        if state.cli_dl_state.get("running"):
                            raise RuntimeError("CLI 模板正在下载中，请稍候")
                    mode, up_raw, ext_port = _resolve_proxy_source(state, body)
                    with state.lock:
                        state.cli_dl_state = {"running": True, "stage": "starting", "message": "准备下载官方 Claude Code CLI...", "percent": 1, "version": "", "ok": None}

                    def _bg_cli():
                        def _cb(ev: dict):
                            with state.lock:
                                state.cli_dl_state = {"running": ev["stage"] not in ("done", "error"), **ev}
                        try:
                            template_downloader.download_official_cli_template(mode=mode, upstream_raw=up_raw, external_port=ext_port, progress_cb=_cb)
                            for s in state.store.list_slots():
                                try:
                                    slot_guard.provision_slot_cli(s, slots_dir=state.slots_dir, force=False)
                                except Exception:
                                    pass
                            state.invalidate_fw_cache()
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
                    self._send_json(200, {"ok": True, **res})
                    return

                if path == "/api/env/archive_residue":
                    req_paths = body.get("paths") or []
                    if not isinstance(req_paths, list):
                        raise ValueError("paths 参数无效")
                    # Strict allowlist: only permit archiving paths reported by scan_legacy_residue or unshielded global claude bins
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
                    self._send_json(200, res)
                    return

                if path == "/api/env/create_shortcuts":
                    takeover = bool(body.get("takeover_unprotected"))
                    if platform_util.IS_WINDOWS:
                        cmd = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", config.WIN_SHORTCUT_SCRIPT]
                        if takeover:
                            cmd.append("-TakeoverUnprotected")
                        res = platform_util.run_quiet(cmd, timeout=20)
                        if res.returncode != 0:
                            raise RuntimeError(f"创建桌面快捷方式失败: {(res.stderr or res.stdout).strip()}")
                        self._send_json(200, {"ok": True, "output": res.stdout.strip()})
                    elif platform_util.IS_MACOS:
                        res = platform_util.run_quiet(["bash", config.MAC_APP_SCRIPT], timeout=25)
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


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SBClaude · Claude 本地安全网络保护台</title>
<link rel="icon" href="/favicon.ico" />
<style>
  :root {
    --bg: #faf8f5; --surface: #ffffff; --surface-soft: #f4efe8; --border: #e7dfd4;
    --text: #1c1a17; --muted: #6e665c; --brand: #c96442; --brand-dark: #a94f31;
    --ok: #1f8a5b; --ok-bg: #e7f6ee; --warn: #b4690e; --warn-bg: #fef4e4;
    --err: #c9372c; --err-bg: #fdecec; --console: #1a1815;
    --radius: 14px; --shadow: 0 2px 10px rgba(28,26,23,.05);
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; background: var(--bg); color: var(--text); }
  .topbar { position: sticky; top: 0; z-index: 20; display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 11px 20px; background: rgba(250,248,245,.94); backdrop-filter: blur(8px); border-bottom: 1px solid var(--border); flex-wrap: wrap; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
  .brand img { width: 30px; height: 30px; border-radius: 8px; }
  .pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: var(--surface-soft); border: 1px solid var(--border); }
  .pill.ok { background: var(--ok-bg); color: var(--ok); border-color: #bfe6d2; }
  .pill.warn { background: var(--warn-bg); color: var(--warn); border-color: #f4d6a5; }
  .pill.err { background: var(--err-bg); color: var(--err); border-color: #f6c2be; }
  .top-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  button { cursor: pointer; font: inherit; border-radius: 10px; border: 1px solid var(--border); background: var(--surface); color: var(--text); padding: 7px 12px; font-size: 13px; font-weight: 600; transition: .15s; }
  button:hover { background: var(--surface-soft); }
  button.primary { background: var(--brand); color: #fff; border-color: var(--brand); }
  button.primary:hover { background: var(--brand-dark); }
  button.danger { background: var(--err); color: #fff; border-color: var(--err); }
  button.danger:hover { opacity: .9; }
  button.ok-btn { background: var(--ok); color: #fff; border-color: var(--ok); }
  button:disabled { opacity: .55; cursor: not-allowed; }
  .wrap { max-width: 1120px; margin: 16px auto 40px; padding: 0 18px; }
  .tabs { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 14px; }
  .tab { display: inline-flex; align-items: center; gap: 6px; padding: 7px 14px; border-radius: 999px; background: var(--surface); border: 1px solid var(--border); font-size: 13px; font-weight: 600; cursor: pointer; }
  .tab.active { background: var(--text); color: #fff; border-color: var(--text); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: #9b9387; }
  .dot.on { background: #22c55e; box-shadow: 0 0 8px #22c55e; }
  .dot.lock { background: var(--err); }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; box-shadow: var(--shadow); margin-bottom: 14px; }
  .hero { display: grid; grid-template-columns: 160px 1fr; gap: 20px; align-items: center; }
  .orb-wrap { display: flex; flex-direction: column; align-items: center; gap: 8px; }
  .orb { width: 112px; height: 112px; border-radius: 50%; display: flex; flex-direction: column; align-items: center; justify-content: center; font-weight: 800; font-size: 14px; color: #fff; background: radial-gradient(circle at 32% 30%, #e18867, var(--brand)); box-shadow: 0 10px 28px rgba(201,100,66,.28); text-align: center; }
  .orb.safe { background: radial-gradient(circle at 32% 30%, #34b57b, var(--ok)); box-shadow: 0 10px 28px rgba(31,138,91,.30); }
  .orb.locked { background: radial-gradient(circle at 32% 30%, #e05247, var(--err)); box-shadow: 0 10px 28px rgba(201,55,44,.32); }
  .hero-title { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 6px; }
  .hero-title h2 { margin: 0; font-size: 20px; }
  .route-chip { font-family: Consolas, Menlo, monospace; font-size: 12px; background: var(--surface-soft); padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border); display: inline-block; margin-bottom: 10px; }
  .banner { padding: 10px 12px; border-radius: 10px; font-size: 13px; margin-bottom: 10px; display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .banner.err { background: var(--err-bg); color: var(--err); border: 1px solid #f6c2be; }
  .banner.warn { background: var(--warn-bg); color: var(--warn); border: 1px solid #f4d6a5; }
  .banner.ok { background: var(--ok-bg); color: var(--ok); border: 1px solid #bfe6d2; }
  .cwd-bar { display: flex; gap: 8px; align-items: center; margin: 10px 0; }
  .cwd-bar input { flex: 1; padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border); font-family: Consolas, Menlo, monospace; font-size: 12px; }
  .actions-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-top: 10px; }
  .dims-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 8px; }
  .dim-card { border: 1px solid var(--border); border-radius: 10px; padding: 10px; background: var(--surface-soft); cursor: pointer; }
  .dim-card.ok { background: var(--ok-bg); border-color: #bfe6d2; }
  .dim-card.warn { background: var(--warn-bg); border-color: #f4d6a5; }
  .dim-card.err { background: var(--err-bg); border-color: #f6c2be; }
  .dim-card .t { font-size: 11px; font-weight: 700; color: var(--muted); margin-bottom: 4px; }
  .dim-card .v { font-size: 12px; font-weight: 700; word-break: break-word; }
  .dim-detail { margin-top: 8px; font-size: 12px; color: var(--muted); padding: 8px 10px; background: var(--surface-soft); border-radius: 8px; font-family: Consolas, Menlo, monospace; }
  .tpl-bar { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .tpl-box { border: 1px solid var(--border); border-radius: 10px; padding: 12px; background: var(--surface-soft); }
  .prog { height: 6px; border-radius: 99px; background: #e5ddd2; overflow: hidden; margin-top: 6px; }
  .prog > div { height: 100%; background: var(--brand); transition: width .25s; }
  .split { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  .console { background: var(--console); color: #e9e3d8; border-radius: 10px; padding: 12px; font-family: Consolas, Menlo, monospace; font-size: 12px; height: 220px; overflow-y: auto; line-height: 1.5; }
  .log-OK { color: #5ad496; } .log-WARN { color: #f6c453; } .log-ERROR { color: #ff7b72; }
  .conn-tbl { width: 100%; border-collapse: collapse; font-size: 12px; }
  .conn-tbl th, .conn-tbl td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); font-family: Consolas, Menlo, monospace; }
  .audit-list { display: grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap: 8px; margin-top: 10px; }
  .audit-item { padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border); font-size: 12px; }
  .audit-item.ok { background: var(--ok-bg); border-color: #bfe6d2; }
  .audit-item.err { background: var(--err-bg); border-color: #f6c2be; }
  .modal-bg { position: fixed; inset: 0; background: rgba(20,18,15,.52); display: none; align-items: center; justify-content: center; z-index: 50; padding: 16px; }
  .modal-bg.open { display: flex; }
  .modal { background: var(--surface); border-radius: 16px; max-width: 640px; width: 100%; max-height: 88vh; overflow-y: auto; padding: 20px; box-shadow: 0 18px 50px rgba(0,0,0,.25); }
  .field { margin-bottom: 12px; }
  .field label { display: block; font-size: 12px; font-weight: 700; margin-bottom: 4px; color: var(--muted); }
  .field input, .field select, .field textarea { width: 100%; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; font: inherit; font-size: 13px; }
  .field textarea { min-height: 92px; font-family: Consolas, Menlo, monospace; font-size: 12px; }
  .row2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .empty { text-align: center; padding: 44px 20px; }
  .toast { position: fixed; right: 20px; bottom: 20px; background: var(--text); color: #fff; padding: 10px 16px; border-radius: 10px; font-size: 13px; display: none; z-index: 80; max-width: 420px; }
  @media (max-width: 860px) { .hero, .tpl-bar, .split { grid-template-columns: 1fr; } .dims-grid { grid-template-columns: repeat(2, 1fr); } }
</style>
</head>
<body>
<div class="topbar">
  <div class="brand">
    <img src="/assets/claudeguard.png" alt="SBClaude" />
    <span>SBClaude 网络保护台</span>
    <span id="osPill" class="pill">检测中...</span>
    <span id="envPill" class="pill" style="cursor:pointer" onclick="openEnvModal()">环境检查中...</span>
  </div>
  <div class="top-actions">
    <button id="autostartBtn" onclick="toggleAutostart()">开机自启: 检测中</button>
    <button id="strictBtn" onclick="toggleStrictMode()" title="开启后，系统时区不匹配或存在旧 Claude 残留/裸奔快捷方式也将硬拦截启动">🔓 严格模式: 关</button>
    <button onclick="openEnvModal()">🧹 环境清理与快捷方式</button>
    <button onclick="runDeepAudit()">🩺 11项深度体检</button>
    <button id="safeUpgBtn" onclick="runSafeUpgrade()">⬆️ 安全升级</button>
    <button onclick="copyDiagnosticReport()" title="生成不含密码且已打码公网 IP 的诊断摘要，方便排错或提 GitHub Issue">📋 复制诊断</button>
    <button class="danger" onclick="emergencyKillAll()">🔒 紧急拉闸</button>
    <button class="primary" onclick="openSlotModal(null)">➕ 新建账号槽位</button>
  </div>
</div>

<div class="wrap">
  <div id="upgradeBanner"></div>
  <div id="slotTabs" class="tabs"></div>
  <div id="mainArea"></div>
</div>

<!-- Slot Create/Edit Modal -->
<div id="slotModal" class="modal-bg">
  <div class="modal">
    <h3 id="slotModalTitle" style="margin-top:0">新建隔离账号槽位</h3>
    <div class="row2">
      <div class="field"><label>槽位 ID（英文/数字，如 slot-1）</label><input id="fId" placeholder="slot-1" /></div>
      <div class="field"><label>账号显示名（如 主力 Pro / 副号 2）</label><input id="fName" placeholder="主力账号" /></div>
    </div>
    <div class="row2">
      <div class="field"><label>代理接入模式</label>
        <select id="fMode" onchange="onModeChange()">
          <option value="mihomo">独立轻量 Mihomo（推荐：支持 Reality/Hy2/链式/四段式）</option>
          <option value="bridge">内置本地转发器（零依赖：HTTP/SOCKS5 四段式直连）</option>
          <option value="external">外部本地端口（自备监听 127.0.0.1:端口）</option>
        </select>
      </div>
      <div class="field"><label>专属本地监听端口（禁止与其他槽位冲突）</label><input id="fPort" type="number" /></div>
    </div>
    <div id="upstreamBox" class="field">
      <label>上游住宅代理配置（支持粘贴 Clash YAML 节点，或单行 IP:端口:用户名:密码 / socks5://）</label>
      <textarea id="fUpstream" placeholder="示例1（单行四段式）：&#10;1.2.3.4:12345:user:pass&#10;&#10;示例2（Clash 节点 YAML，支持 dialer-proxy 中转链）：&#10;- {name: US-Home, type: socks5, server: 1.2.3.4, port: 12345, username: u, password: p, dialer-proxy: Relay}"></textarea>
    </div>
    <div class="row2">
      <div class="field">
        <label>绑定预期出口公网 IP（创建后锁死防串号）</label>
        <div style="display:flex;gap:6px">
          <input id="fExitIp" placeholder="点击右侧自动实测填入" />
          <button type="button" onclick="detectExitIp()">🔍 实测出口</button>
        </div>
      </div>
      <div class="field">
        <label>进程注入时区（建议与出口地一致）</label>
        <input id="fTz" value="America/Los_Angeles" />
      </div>
    </div>
    <div id="detectResult" style="font-size:12px;color:var(--muted);margin-bottom:10px"></div>
    <div style="display:flex;justify-content:flex-end;gap:8px">
      <button onclick="closeModal('slotModal')">取消</button>
      <button class="primary" onclick="saveSlot()">保存并初始化槽位</button>
    </div>
  </div>
</div>

<!-- Environment Cleanup, Timezone & Shortcut Takeover Modal -->
<div id="envModal" class="modal-bg">
  <div class="modal">
    <h3 style="margin-top:0">🧹 环境体检、旧残留归档与快捷方式安全接管</h3>
    <div id="envModalBody" style="font-size:13px">加载中...</div>
    <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:14px">
      <button onclick="closeModal('envModal')">关闭</button>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
let STATE = null;
let ACTIVE_ID = "";
let EDITING_ID = null;
let SELECTED_DIM = 0;

function toast(msg, isErr=false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.background = isErr ? "#c9372c" : "#1c1a17";
  el.style.display = "block";
  clearTimeout(window._tt);
  window._tt = setTimeout(() => el.style.display = "none", 4200);
}

async function api(url, opts={}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const data = await res.json();
  if (!res.ok || data.ok === false) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}

function activeSlot() {
  if (!STATE || !STATE.slots.length) return null;
  return STATE.slots.find(s => s.id === ACTIVE_ID) || STATE.slots[0];
}

async function refresh(quiet=false) {
  try {
    STATE = await api("/api/overview");
    if (!ACTIVE_ID || !STATE.slots.some(s => s.id === ACTIVE_ID)) {
      ACTIVE_ID = STATE.default_slot_id || (STATE.slots[0]?.id || "");
    }
    render();
    if (STATE.download_state?.running || STATE.cli_download_state?.running || STATE.upgrade_state?.running) pollDownload();
    if (activeSlot()) refreshConnections();
  } catch (e) {
    if (!quiet) toast("刷新失败: " + e.message, true);
  }
}

function render() {
  document.getElementById("osPill").textContent = (STATE.platform === "macos" ? "macOS" : "Windows") + (STATE.mihomo_ready ? " · Mihomo就绪" : " · 内置转发就绪");
  const eq = STATE.env_quick || {};
  const resItems = (eq.residue?.items || []).length;
  const envPill = document.getElementById("envPill");
  envPill.className = "pill " + (resItems ? "warn" : "ok");
  envPill.textContent = resItems ? `⚠️ 发现 ${resItems} 处旧残留` : "✅ 系统无旧残留";

  const ab = document.getElementById("autostartBtn");
  ab.textContent = STATE.autostart_enabled ? "🚀 开机自启: 已开启" : "🚀 开机自启: 已关闭";
  ab.className = STATE.autostart_enabled ? "ok-btn" : "";

  const sb = document.getElementById("strictBtn");
  sb.textContent = STATE.strict_mode ? "🔒 严格模式: 开" : "🔓 严格模式: 关";
  sb.className = STATE.strict_mode ? "primary" : "";

  const ub = document.getElementById("upgradeBanner");
  const us = STATE.upgrade_state || {};
  document.getElementById("safeUpgBtn").disabled = !!us.running;
  if (us.message && us.stage !== "idle") {
    const ucls = us.ok === false ? "err" : (us.ok === true ? "ok" : "warn");
    ub.innerHTML = `<div class="banner ${ucls}" style="display:block"><div><strong>⬆️ 一键安全升级：</strong>${esc(us.message)} (${us.percent||0}%)</div><div class="prog"><div style="width:${us.percent||0}%"></div></div></div>`;
  } else {
    ub.innerHTML = "";
  }

  const tabs = document.getElementById("slotTabs");
  tabs.innerHTML = STATE.slots.map(s => {
    const dotCls = s.lock_state?.locked ? "lock" : (s.runtime?.any_running ? "on" : "");
    return `<div class="tab ${s.id===ACTIVE_ID?'active':''}" onclick="selectSlot('${esc(s.id)}')">
      <span class="dot ${dotCls}"></span>
      <span>${esc(s.name)}</span>
      <span style="opacity:.7;font-size:11px">:${s.local_port}</span>
      ${s.is_default ? '<span style="font-size:10px;background:#c96442;color:#fff;padding:1px 6px;border-radius:99px">默认</span>' : ''}
    </div>`;
  }).join("");

  const slot = activeSlot();
  const main = document.getElementById("mainArea");
  if (!slot) {
    main.innerHTML = `<div class="card empty">
      <h2>欢迎使用 SBClaude 本地安全保护台</h2>
      <p style="color:var(--muted);max-width:560px;margin:8px auto 18px">单号开箱即用，也支持多号同屏隔离。第 1 步请点击下方按钮新建您的第一个账号槽位（粘贴独立住宅代理或 Clash 节点 YAML），接着一键下载官方绿色桌面端/CLI 模板即可安全使用。</p>
      <div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap">
        <button class="primary" onclick="openSlotModal(null)">➕ 新建第 1 个账号槽位</button>
        <button onclick="openEnvModal()">🧹 先做环境清理与快捷方式设置</button>
      </div>
    </div>`;
    return;
  }

  const running = slot.runtime?.running;
  const cliRunning = slot.runtime?.cli_running;
  const locked = slot.lock_state?.locked;
  const fwOk = slot.firewall?.ok;
  const orbCls = locked ? "locked" : ((running || cliRunning || fwOk) ? "safe" : "");
  const orbText = locked ? "已拉闸锁定" : (running ? "防护运行中" : (cliRunning ? "CLI 保护中" : (fwOk ? "护盾待命" : "待施加锁")));

  let banners = "";
  if (locked) {
    banners += `<div class="banner err"><span>🔒 Fail-Closed 已拉闸：${esc(slot.lock_state.reason)}</span><button onclick="runCheck(true)">🔄 复检并解锁</button></div>`;
  }
  if (!fwOk) {
    banners += `<div class="banner warn"><span>🧱 内核防火墙未死锁（${esc(slot.firewall?.summary)}）——必须上锁后才允许启动</span><button class="primary" onclick="applyFirewall()">🧱 一键施加防火墙死锁</button></div>`;
  }
  if (slot.tz_check && slot.tz_check.matched === false) {
    banners += `<div class="banner warn"><span>🕒 时区/区域提示：${esc(slot.tz_check.summary)}（${esc(slot.tz_check.fix_hint || slot.tz_check.detail)}）</span><button onclick="openEnvModal()">查看同步建议</button></div>`;
  }

  const dims = slot.last_gate?.dims || [
    {title:"1. 防串号边界", ok: slot.exe_ready, summary: slot.exe_ready ? slot.exe_name : "待下载桌面模板", detail: `端口=${slot.local_port} | 出口=${slot.expected_exit_ip}`},
    {title:"2. 地理与时区校验", ok: !(slot.geo?.blocked), warn: slot.tz_check?.matched === false, summary: slot.tz_check?.summary || "待实测", detail: slot.tz_check?.detail || ""},
    {title:"3. 专属代理端口", ok: slot.port_alive, summary: slot.port_alive ? `:${slot.local_port} 在线` : `:${slot.local_port} 待命`, detail: `${slot.mode} | ${slot.upstream_display}`},
    {title:"4. 实测出口 IP", ok: !!slot.geo?.ok, summary: slot.expected_exit_ip, detail: `${slot.geo?.summary || '点击下方 6 维复检实测'} | 48h唯一IP=${slot.cnt_48h}`},
    {title:"5. 内核防火墙锁", ok: fwOk, summary: slot.firewall?.summary || "", detail: slot.firewall?.detail || ""},
    {title:"6. 配置与环境纯净", ok: !locked, warn: resItems > 0, summary: locked ? "已拉闸" : (resItems ? `有${resItems}处旧残留` : "隔离纯净"), detail: `登录态=${slot.logged_in?.logged_in ? slot.logged_in.sources.join('+') : '未登录'}`},
  ];
  const selDim = dims[SELECTED_DIM] || dims[0];

  const tpl = STATE.template || {};
  const cliTpl = STATE.cli_template || {};
  const dls = STATE.download_state || {};
  const cdls = STATE.cli_download_state || {};

  const audit = slot.last_audit;
  let auditHtml = "";
  if (audit && audit.items) {
    auditHtml = `<div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <strong>🩺 11 项深度防漏体检报告（${audit.passed}/${audit.total} · ${esc(audit.checked_at)}）</strong>
        <button onclick="runDeepAudit()">重新体检</button>
      </div>
      <div class="audit-list">
        ${audit.items.map(it => `<div class="audit-item ${it.ok?'ok':'err'}"><strong>${it.ok?'✅':'❌'} ${esc(it.name)}</strong><div style="margin-top:3px;color:var(--muted)">${esc(it.detail)}</div></div>`).join("")}
      </div>
    </div>`;
  }

  main.innerHTML = `
  <div class="card">
    <div class="hero">
      <div class="orb-wrap">
        <div class="orb ${orbCls}"><div>${orbText}</div><div style="font-size:11px;opacity:.9;margin-top:4px">${esc(slot.id)}</div></div>
        ${slot.is_default ? '<span class="pill ok">桌面快捷方式默认入口</span>' : `<button style="font-size:11px;padding:4px 8px" onclick="setDefaultSlot()">设为默认主槽位</button>`}
      </div>
      <div>
        <div class="hero-title">
          <h2>${esc(slot.name)}</h2>
          <span class="pill ${slot.logged_in?.logged_in?'ok':''}">${slot.logged_in?.logged_in ? '已登录 ('+esc(slot.logged_in.sources.join('/'))+')' : '未登录'}</span>
          ${slot.geo?.summary ? `<span class="pill">${esc(slot.geo.summary)}</span>` : ''}
          <span class="pill">48h唯一IP: ${slot.cnt_48h}</span>
        </div>
        <div class="route-chip">127.0.0.1:${slot.local_port} (${esc(slot.mode)}) ➔ 锁定出口 ${esc(slot.expected_exit_ip)} · 时区 ${esc(slot.tz)}</div>
        ${banners}
        <div class="cwd-bar">
          <span style="font-size:12px;color:var(--muted);white-space:nowrap">CLI 工作目录:</span>
          <input id="cliCwd" value="${esc(window._lastCwd || '')}" placeholder="留空则使用用户主目录，或填入项目绝对路径（供付费 Claude Code CLI 使用）" />
        </div>
        <div class="actions-grid">
          <button class="primary" onclick="startDesktop()">${running ? '🪟 切回桌面端窗口' : '🚀 受保护启动桌面端'}</button>
          <button class="ok-btn" onclick="launchCli()">💻 启动付费 Claude Code</button>
          <button onclick="runCheck(false)">🔍 6 维门禁复检</button>
          <button onclick="applyFirewall()">🧱 施加防火墙死锁</button>
          <button onclick="openIsolatedBrowser()" title="复用本机 Chrome/Edge 启动独立数据目录+远程DNS+禁WebRTC/QUIC/扩展的轻量隔离登录窗（多号仍建议搭配 AdsPower）">🧭 隔离登录浏览器</button>
          <button onclick="openAdsPower()" title="高价值多号推荐使用专业指纹浏览器 AdsPower，点击复制本槽位专属代理地址">🌐 AdsPower / 复制代理</button>
          <button onclick="deliverUriPrompt()">🔗 投递 claude:// 链接</button>
          <button onclick="openSlotModal(activeSlot())">⚙️ 编辑槽位</button>
          <button onclick="archiveReset()">♻️ 归档重置会话</button>
          <button onclick="removeSlot()">🗑️ 移出列表</button>
        </div>
      </div>
    </div>
  </div>

  <div class="card">
    <div class="dims-grid">
      ${dims.map((d, i) => {
        const cls = !d.ok ? 'err' : (d.warn ? 'warn' : 'ok');
        return `<div class="dim-card ${cls}" onclick="SELECTED_DIM=${i};render()">
          <div class="t">${esc(d.title)}</div>
          <div class="v">${!d.ok?'❌':(d.warn?'⚠️':'✅')} ${esc(d.summary)}</div>
        </div>`;
      }).join("")}
    </div>
    <div class="dim-detail"><strong>${esc(selDim.title)}：</strong>${esc(selDim.detail || selDim.summary)}</div>
  </div>

  <div class="card">
    <div class="tpl-bar">
      <div class="tpl-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div><strong>🖥️ 官方桌面端独立模板</strong> <span class="pill ${tpl.ready?'ok':'warn'}">${tpl.ready ? ('v'+(tpl.version||'已就绪')) : '未下载'}</span></div>
          <div style="display:flex;gap:6px">
            <button onclick="downloadTemplate()" ${dls.running?'disabled':''}>⬇️ ${tpl.ready?'更新模板':'下载官方桌面模板'}</button>
            ${tpl.ready ? `<button onclick="rebuildDesktop()">🔄 同步到本槽位</button>` : ''}
          </div>
        </div>
        ${dls.message ? `<div style="font-size:12px;color:var(--muted);margin-top:6px">${esc(dls.message)} (${dls.percent||0}%)</div><div class="prog"><div style="width:${dls.percent||0}%"></div></div>` : ''}
      </div>
      <div class="tpl-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
          <div><strong>💻 官方 Claude Code CLI (付费)</strong> <span class="pill ${cliTpl.ready?'ok':''}">${cliTpl.ready ? ('v'+(cliTpl.version||'已就绪')) : '未下载'}</span></div>
          <div style="display:flex;gap:6px">
            <button onclick="downloadCliTemplate()" ${cdls.running?'disabled':''}>⬇️ ${cliTpl.ready?'更新 CLI':'下载官方 CLI'}</button>
            ${cliTpl.ready ? `<button onclick="syncSlotCli()">🔄 同步到本槽位</button>` : ''}
          </div>
        </div>
        ${cdls.message ? `<div style="font-size:12px;color:var(--muted);margin-top:6px">${esc(cdls.message)} (${cdls.percent||0}%)</div><div class="prog"><div style="width:${cdls.percent||0}%"></div></div>` : ''}
      </div>
    </div>
  </div>

  ${auditHtml}

  <div class="split">
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <strong>📡 实时 TCP/UDP 抓流审计</strong>
        <div style="display:flex;gap:6px">
          <button onclick="refreshConnections()">刷新</button>
          <button class="danger" onclick="stopSlot()">⏹ 停止本槽位</button>
        </div>
      </div>
      <div id="connBox" style="max-height:220px;overflow-y:auto;font-size:12px;color:var(--muted)">等待刷新...</div>
    </div>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <strong>📜 本槽位安全护盾日志</strong>
        <span style="font-size:11px;color:var(--muted)">${esc(slot.exe_name)}</span>
      </div>
      <div class="console">${(slot.logs||[]).map(ln => {
        const cls = ln.includes("[ERROR]") ? "log-ERROR" : (ln.includes("[WARN]") ? "log-WARN" : (ln.includes("[OK]") ? "log-OK" : ""));
        return `<div class="${cls}">${esc(ln)}</div>`;
      }).join("") || '<div style="opacity:.6">暂无日志</div>'}</div>
    </div>
  </div>`;
}

function selectSlot(id) { ACTIVE_ID = id; SELECTED_DIM = 0; render(); refreshConnections(); }

async function refreshConnections() {
  const slot = activeSlot();
  const box = document.getElementById("connBox");
  if (!slot || !box) return;
  try {
    const data = await api("/api/slot/connections?slot_id=" + encodeURIComponent(slot.id));
    if (!data.running) {
      box.innerHTML = `<div style="padding:18px 0">当前未运行（空闲零外连 ✅）</div>`;
      return;
    }
    const hdr = `<div style="margin-bottom:6px">进程=${data.total_procs} (桌面 ${data.app_count} / CLI ${data.cli_count}) | 安全连:${slot.local_port}=${data.established_safe} | 异常=${data.unsafe_count} | UDP=${data.udp_count}</div>`;
    const rows = (data.connections || []).map(c => `<tr style="color:${c.safe?'var(--ok)':'var(--err)'}"><td>${c.role}#${c.pid}</td><td>${c.proto}</td><td>${esc(c.remote)}</td><td>${esc(c.label)}</td></tr>`).join("");
    box.innerHTML = hdr + (rows ? `<table class="conn-tbl"><thead><tr><th>角色</th><th>协议</th><th>远端</th><th>判定</th></tr></thead><tbody>${rows}</tbody></table>` : "暂无活跃外连");
  } catch (e) { box.textContent = "抓流失败: " + e.message; }
}

function openSlotModal(slot) {
  EDITING_ID = slot ? slot.id : null;
  document.getElementById("slotModalTitle").textContent = slot ? `编辑槽位 (${slot.id})` : "新建隔离账号槽位";
  document.getElementById("fId").value = slot ? slot.id : `slot-${(STATE?.slots?.length||0)+1}`;
  document.getElementById("fId").disabled = !!slot;
  document.getElementById("fName").value = slot ? slot.name : `账号 ${(STATE?.slots?.length||0)+1}`;
  document.getElementById("fMode").value = slot ? slot.mode : (STATE?.mihomo_ready ? "mihomo" : "bridge");
  document.getElementById("fPort").value = slot ? slot.local_port : (STATE?.next_free_port || 18101);
  document.getElementById("fUpstream").value = "";
  document.getElementById("fUpstream").placeholder = slot ? "留空则保留当前已加密保存的上游配置，粘贴新内容则覆盖" : "粘贴 Clash YAML 节点，或单行 IP:端口:用户名:密码";
  document.getElementById("fExitIp").value = slot ? slot.expected_exit_ip : "";
  document.getElementById("fExitIp").disabled = !!slot;
  document.getElementById("fTz").value = slot ? slot.tz : "America/Los_Angeles";
  document.getElementById("detectResult").textContent = "";
  onModeChange();
  document.getElementById("slotModal").classList.add("open");
}

function closeModal(id) { document.getElementById(id).classList.remove("open"); }
function onModeChange() {
  document.getElementById("upstreamBox").style.display = document.getElementById("fMode").value === "external" ? "none" : "block";
}

async function detectExitIp() {
  const el = document.getElementById("detectResult");
  el.textContent = "正在通过该配置双栈实测出口 IP 与地理归属...";
  try {
    const res = await api("/api/slot/detect_ip", {
      method: "POST",
      body: JSON.stringify({
        mode: document.getElementById("fMode").value,
        upstream_raw: document.getElementById("fUpstream").value,
        local_port: Number(document.getElementById("fPort").value || 0),
      }),
    });
    if (!EDITING_ID) document.getElementById("fExitIp").value = res.ip;
    if (res.geo?.timezone) document.getElementById("fTz").value = res.geo.timezone;
    el.innerHTML = `<span style="color:var(--ok)">✅ 实测出口: <strong>${esc(res.ip)}</strong> (${res.ms}ms) ${res.geo?.summary ? '· '+esc(res.geo.summary) : ''}</span>`;
  } catch (e) {
    el.innerHTML = `<span style="color:var(--err)">❌ ${esc(e.message)}</span>`;
  }
}

async function saveSlot() {
  try {
    const res = await api("/api/slot/save", {
      method: "POST",
      body: JSON.stringify({
        id: document.getElementById("fId").value,
        name: document.getElementById("fName").value,
        mode: document.getElementById("fMode").value,
        local_port: Number(document.getElementById("fPort").value),
        expected_exit_ip: document.getElementById("fExitIp").value,
        upstream_raw: document.getElementById("fUpstream").value,
        tz: document.getElementById("fTz").value,
        keep_existing_secret: !!EDITING_ID && !document.getElementById("fUpstream").value.trim(),
      }),
    });
    ACTIVE_ID = res.slot.id;
    closeModal("slotModal");
    toast("槽位已保存并完成目录隔离初始化");
    await refresh();
  } catch (e) { toast("保存失败: " + e.message, true); }
}

async function setDefaultSlot() {
  try { await api("/api/slot/set_default", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast("已设为桌面快捷方式默认启动槽位"); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function toggleAutostart() {
  try { const r = await api("/api/autostart/toggle", { method:"POST", body: JSON.stringify({enabled: !STATE.autostart_enabled}) }); toast(r.autostart_enabled ? "已开启开机静默自启" : "已关闭开机自启"); await refresh(); }
  catch (e) { toast("自启切换失败: " + e.message, true); }
}
async function toggleStrictMode() {
  try {
    const next = !STATE.strict_mode;
    await api("/api/strict_mode/toggle", { method:"POST", body: JSON.stringify({enabled: next}) });
    toast(next ? "已开启严格模式：时区不匹配或存在旧残留将硬拦截启动 🔒" : "已切回标准模式：时区与旧残留改为黄灯提示");
    await refresh();
  } catch (e) { toast("切换失败: " + e.message, true); }
}
async function runSafeUpgrade() {
  if (!ACTIVE_ID) return toast("请先新建至少一个槽位", true);
  if (!confirm("将通过当前槽位独立代理检查官方新版 → 下载验签 → 停机同步本槽位 → 自动重锁防火墙，确认开始？")) return;
  try {
    await api("/api/upgrade/safe", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) });
    toast("已开始一键安全升级，请留意上方进度条与 UAC 弹窗");
    pollDownload();
    await refresh(true);
  } catch (e) { toast(e.message, true); }
}
async function copyDiagnosticReport() {
  try {
    const r = await api("/api/diagnostic/export?slot_id=" + encodeURIComponent(ACTIVE_ID || ""));
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(r.markdown);
      toast("已复制脱敏诊断报告（已自动打码公网 IP，可直接贴进 GitHub Issue）✅");
    } else {
      prompt("请复制以下脱敏诊断报告：", r.markdown);
    }
  } catch (e) { toast("导出失败: " + e.message, true); }
}
async function runCheck(unlock=false) {
  toast("正在执行 6 维 Fail-Closed 门禁复检...");
  try { const r = await api("/api/slot/check", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID, unlock}) }); toast(`6 维体检完成: ${r.gate.passed}/${r.gate.total}`, !r.gate.ok); await refresh(); }
  catch (e) { toast("复检失败: " + e.message, true); }
}
async function startDesktop() {
  try { const r = await api("/api/slot/start", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast(r.message); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function stopSlot() {
  try { await api("/api/slot/stop", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast("已停止该槽位全部进程"); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function launchCli() {
  const cwd = document.getElementById("cliCwd")?.value || "";
  window._lastCwd = cwd;
  try { const r = await api("/api/slot/launch_cli", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID, cwd}) }); toast(`已启动受保护终端 (${r.cli_exe})`); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function applyFirewall() {
  toast(STATE.platform==="windows" ? "正在唤起管理员 UAC 施加内核防火墙死锁..." : "正在查询 macOS PF 命令...");
  try {
    const r = await api("/api/slot/firewall", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) });
    if (r.manual_cmd) alert(r.message);
    else toast("防火墙死锁校验通过 ✅");
    await refresh();
  } catch (e) { toast(e.message, true); }
}
async function openIsolatedBrowser() {
  const url = prompt("将在本槽位轻量隔离浏览器中打开（独立Cookie/禁本地DNS/禁WebRTC/禁扩展；注意不改底层硬件指纹，高价值多号仍建议用 AdsPower）：", "https://claude.ai");
  if (!url) return;
  toast("正在校验槽位出口并启动轻量隔离登录浏览器...");
  try {
    const r = await api("/api/slot/open_browser", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID, url}) });
    toast(r.message);
    await refresh(true);
  } catch (e) { toast(e.message, true); }
}
async function openAdsPower() {
  try {
    const r = await api("/api/slot/open_adspower", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) });
    if (navigator.clipboard) navigator.clipboard.writeText(r.proxy).catch(()=>{});
    toast(r.message);
  } catch (e) { toast(e.message, true); }
}
async function deliverUriPrompt() {
  const uri = prompt("请粘贴登录邮件或浏览器中的 claude:// 回调链接：");
  if (!uri) return;
  try { await api("/api/slot/deliver_uri", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID, uri}) }); toast("已定向投递登录回调链接 ✅"); }
  catch (e) { toast(e.message, true); }
}
async function runDeepAudit() {
  if (!ACTIVE_ID) return toast("请先新建账号槽位", true);
  toast("正在执行 11 项深度防漏体检（约 5-12 秒）...");
  try { const r = await api("/api/slot/audit", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast(`深度体检完成: ${r.audit.passed}/${r.audit.total}`, !r.audit.ok); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function archiveReset() {
  if (!confirm("将把本槽位的 desktop-data、env 和 profile 登录凭证安全归档（不会永久删除），确认继续？")) return;
  try { const r = await api("/api/slot/reset", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast("已安全归档至 " + r.archived_to); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function removeSlot() {
  if (!confirm(`确定将槽位 ${ACTIVE_ID} 移出列表？（磁盘上的 slots/${ACTIVE_ID} 数据目录将完整保留）`)) return;
  try { const r = await api("/api/slot/remove", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast(r.message); ACTIVE_ID=""; await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function emergencyKillAll() {
  if (!confirm("紧急拉闸将立即终止所有槽位桌面端/CLI 进程并锁定全部槽位，确认？")) return;
  try { const r = await api("/api/emergency/kill_all", { method:"POST", body: "{}" }); toast(`紧急拉闸完成，已锁定 ${r.locked_slots.length} 个槽位`); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function downloadTemplate() {
  try { await api("/api/template/download", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast("已开始通过当前槽位独立代理下载官方桌面端模板"); pollDownload(); }
  catch (e) { toast(e.message, true); }
}
async function downloadCliTemplate() {
  try { await api("/api/cli/download", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast("已开始通过当前槽位独立代理下载官方 Claude Code CLI"); pollDownload(); }
  catch (e) { toast(e.message, true); }
}
async function checkOfficialUpdate() {
  if (!ACTIVE_ID) return toast("请先新建至少一个槽位", true);
  toast("正在通过独立代理检查官方最新版本...");
  try {
    const r = await api("/api/template/check_update", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) });
    toast(r.update_available ? `发现官方新版 v${r.latest_version}（当前 ${r.current_version||'未下载'}）` : `已是官方最新版 v${r.latest_version} ✅`);
  } catch (e) { toast(e.message, true); }
}
async function rebuildDesktop() {
  try { await api("/api/slot/rebuild", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast("已同步最新桌面模板，请重新点击「施加防火墙死锁」"); await refresh(); }
  catch (e) { toast(e.message, true); }
}
async function syncSlotCli() {
  try { await api("/api/slot/sync_cli", { method:"POST", body: JSON.stringify({slot_id: ACTIVE_ID}) }); toast("已同步最新 CLI 到本槽位，请重新点击「施加防火墙死锁」"); await refresh(); }
  catch (e) { toast(e.message, true); }
}
function pollDownload() {
  clearInterval(window._dlPoll);
  window._dlPoll = setInterval(async () => {
    await refresh(true);
    if (!STATE?.download_state?.running && !STATE?.cli_download_state?.running && !STATE?.upgrade_state?.running) clearInterval(window._dlPoll);
  }, 1000);
}

async function openEnvModal() {
  document.getElementById("envModal").classList.add("open");
  const body = document.getElementById("envModalBody");
  body.textContent = "正在扫描系统旧残留、未受保护快捷方式与时区一致性...";
  try {
    const r = await api("/api/env/scan?slot_id=" + encodeURIComponent(ACTIVE_ID || ""));
    const items = r.residue.items || [];
    const scs = r.residue.unprotected_shortcuts || [];
    const msix = r.residue.msix_packages || [];
    const tz = r.tz_check || {};
    const exitIana = r.exit_geo?.timezone || "";
    const origTz = r.original_os_tz || "";
    const curOsTz = r.os_tz?.tz || "";
    const canSyncTz = (tz.matched === false) && !!exitIana && !(r.exit_geo?.blocked);
    const canRestoreTz = !!origTz && origTz.toLowerCase() !== curOsTz.toLowerCase();
    body.innerHTML = `
      <div class="banner ${tz.matched===false?'warn':'ok'}" style="display:block">
        <div><strong>🕒 系统时区 / 区域 vs 出口地理：</strong>${esc(tz.summary)}<div style="font-size:12px;margin-top:3px">${esc(tz.detail)}${tz.fix_hint ? '<br>参考命令：<code>'+esc(tz.fix_hint)+'</code>' : ''}</div></div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">
          ${canSyncTz ? `<button class="primary" onclick="syncOsTimezone('${esc(exitIana)}')">🕒 一键同步系统时区到 ${esc(exitIana)}</button>` : ''}
          ${canRestoreTz ? `<button onclick="restoreOsTimezone('${esc(origTz)}')">↩️ 恢复原系统时区 (${esc(origTz)})</button>` : ''}
        </div>
      </div>
      <div style="margin:12px 0">
        <strong>1. 旧 Claude 残留文件/目录（共 ${items.length} 项）</strong>
        ${items.length ? `<div style="margin-top:6px">${items.map((it,i)=>`<label style="display:block;padding:4px 0"><input type="checkbox" class="resChk" value="${esc(it.path)}" checked /> <strong>${esc(it.label)}</strong> · <code>${esc(it.path)}</code></label>`).join("")}</div>
        <button class="primary" style="margin-top:8px" onclick="archiveSelectedResidue()">📦 一键安全归档选中残留（不永久删除）</button>`
        : '<div style="color:var(--ok);margin-top:4px">✅ 未发现旧 Claude 目录或登录残留</div>'}
        ${msix.length ? `<div style="color:var(--warn);margin-top:6px">⚠️ 检测到 Microsoft Store 版 Claude (${esc(msix.join(', '))})，建议在系统「应用与功能」中手动卸载防误点。</div>` : ''}
      </div>
      <hr style="border:none;border-top:1px solid var(--border);margin:14px 0" />
      <div>
        <strong>2. 桌面安全快捷方式 & 未受保护入口接管</strong>
        <p style="color:var(--muted);margin:6px 0">在桌面生成「Claude 网络保护台」和「Claude 桌面版 (安全防护)」无黑框快捷方式${r.platform==='macos'?'（macOS 生成到 ~/Applications .app）':''}。</p>
        ${scs.length ? `<div style="color:var(--warn);margin-bottom:8px">⚠️ 发现 ${scs.length} 个未受保护的 Claude 快捷方式：${scs.map(x=>`<code>${esc(x.path)}</code>`).join('、')}</div>` : '<div style="color:var(--ok);margin-bottom:8px">✅ 未发现裸奔 Claude 快捷方式</div>'}
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button class="primary" onclick="createShortcuts(false)">🖥️ 生成桌面无黑框图标</button>
          ${r.platform==='windows' ? `<button onclick="createShortcuts(true)">🛡️ 生成图标并接管裸奔快捷方式</button>` : ''}
          ${r.platform==='windows' ? `<button onclick="bindClaudeUri()">🔗 绑定 claude:// 协议到安全入口</button>` : ''}
        </div>
        ${r.platform==='windows' ? `<div style="font-size:11px;color:var(--muted);margin-top:6px">当前 claude:// 注册表：<code>${esc(r.claude_uri_binding || '未设置')}</code></div>` : ''}
      </div>`;
  } catch (e) { body.innerHTML = `<div style="color:var(--err)">扫描失败: ${esc(e.message)}</div>`; }
}

async function archiveSelectedResidue() {
  const paths = [...document.querySelectorAll(".resChk:checked")].map(el => el.value);
  if (!paths.length) return toast("请至少勾选一项", true);
  try { const r = await api("/api/env/archive_residue", { method:"POST", body: JSON.stringify({paths}) }); toast(`已归档 ${r.moved.length} 项到 ${r.archive_dir}`); openEnvModal(); refresh(true); }
  catch (e) { toast(e.message, true); }
}
async function createShortcuts(takeover) {
  try { const r = await api("/api/env/create_shortcuts", { method:"POST", body: JSON.stringify({takeover_unprotected: takeover}) }); toast("桌面安全快捷方式已生成 ✅"); openEnvModal(); }
  catch (e) { toast(e.message, true); }
}
async function bindClaudeUri() {
  try { await api("/api/env/bind_uri", { method:"POST", body: "{}" }); toast("已将 claude:// 回调安全绑定到默认保护槽位 ✅"); openEnvModal(); }
  catch (e) { toast(e.message, true); }
}
async function syncOsTimezone(targetIana) {
  if (!confirm(`将把本机系统时区同步为 ${targetIana}（原系统时区会自动备份，随时可一键恢复），确认继续？`)) return;
  try {
    const r = await api("/api/env/sync_tz", { method:"POST", body: JSON.stringify({target_tz: targetIana}) });
    toast(`已同步系统时区：${r.before} ➔ ${r.after} ✅`);
    openEnvModal(); refresh(true);
  } catch (e) { toast(e.message, true); }
}
async function restoreOsTimezone(origTz) {
  if (!confirm(`确认将系统时区恢复回原来的 ${origTz}？`)) return;
  try {
    const r = await api("/api/env/restore_tz", { method:"POST", body: "{}" });
    toast(`已恢复原系统时区：${r.after} ✅`);
    openEnvModal(); refresh(true);
  } catch (e) { toast(e.message, true); }
}

refresh();
setInterval(() => refresh(true), 6000);
</script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="SBClaude Web Protection Dashboard")
    parser.add_argument("--host", default=config.PANEL_HOST)
    parser.add_argument("--port", type=int, default=config.PANEL_PORT)
    parser.add_argument("--slots-json", default=config.SLOTS_JSON)
    parser.add_argument("--slots-dir", default=config.SLOTS_DIR)
    parser.add_argument("--no-browser", action="store_true", help="Run silently without opening app window")
    parser.add_argument("--no-bg-audit", action="store_true", help="Disable background hunter & 30-min audit threads")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}/"
    # Single-instance behavior: verify it is actually SBClaude listening on args.port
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
                platform_util.open_app_window(url)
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

    server = ThreadingHTTPServer((args.host, args.port), make_handler(state))
    if not args.no_browser:
        threading.Timer(0.4, lambda: platform_util.open_app_window(url)).start()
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
                platform_util.run_quiet(["osascript", "-e", f'display dialog "{str(_fatal)}" buttons {{"好"}} default button 1 with icon stop with title "SBClaude 启动异常"'], timeout=6)
            except Exception:
                pass
        sys.stderr.write(_msg + "\n")
        sys.exit(1)
