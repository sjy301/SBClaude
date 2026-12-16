"""Cross-platform per-slot protected launcher & runtime watchdog (Desktop + Paid CLI).

Features:
  - 6-dim Fail-Closed pre-flight gate before launch.
  - Manages isolated Mihomo or built-in proxy bridge lifecycle.
  - Monitors local route-IP switch (Wi-Fi/NIC change), OS sleep/resume, proxy drop, and exit IP drift.
  - Supports `--launch-default` (invoked by Desktop shortcut "Claude 桌面版 (安全防护)").
  - Supports `--guard-only` and `--launch-cli` for paid Claude Code CLI protection.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import shlex
import subprocess
import sys
import threading
import time

if sys.version_info < (3, 10):
    _msg = f"SBClaude 需要 Python 3.10+（当前 {sys.version.split()[0]}），请从 python.org 升级后重试。"
    if sys.platform == "win32":
        try:
            ctypes.windll.user32.MessageBoxW(None, _msg, "SBClaude Python 版本过低", 0x10)
        except Exception:
            pass
    sys.stderr.write(_msg + "\n")
    sys.exit(1)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import platform_util
import slot_guard
import slot_mihomo
from slot_proxy import SlotProxyServer

CLAUDE_URI_REG_PATH = r"Software\Classes\claude\shell\open\command"


def read_claude_uri_reg() -> str | None:
    if not platform_util.IS_WINDOWS:
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, CLAUDE_URI_REG_PATH, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, "")
            return str(val)
    except OSError:
        return None


def bind_claude_uri_to_default_slot() -> tuple[bool, str]:
    """Bind Windows HKCU claude:// URI handler to SBClaude's silent safe launcher."""
    if not platform_util.IS_WINDOWS:
        return False, "macOS 无需写入 Windows 注册表"
    import winreg
    if config.IS_FROZEN:
        expected = f'"{sys.executable}" --internal-slot_watchdog --launch-default --uri "%1"'
    else:
        vbs = os.path.join(config.BUNDLE_DIR, "scripts", "windows", "Launch-Desktop-Silent.vbs")
        expected = f'wscript.exe "{vbs}" "%1"'
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CLAUDE_URI_REG_PATH) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, expected)
    return True, expected


def _restore_claude_uri_if_needed(original_val: str | None, slot_root: str, slot_id: str, slots_dir: str) -> None:
    if not platform_util.IS_WINDOWS or original_val is None:
        return
    cur = read_claude_uri_reg() or ""
    if os.path.normcase(os.path.abspath(slot_root)) in os.path.normcase(cur):
        import winreg
        try:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CLAUDE_URI_REG_PATH) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, original_val)
            slot_guard.append_slot_log(slot_id, "[ProtocolGuard] 已恢复 claude:// 协议指向防槽位抢占", "INFO", slots_dir)
        except OSError:
            pass


def _list_slot_pids(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> dict[str, list[int]]:
    paths = config.slot_paths(slot_id, slots_dir)
    if platform_util.IS_WINDOWS:
        exe_name = paths["exe_name"]
        cli_name = paths["cli_exe_name"]
        bdir_pat = paths["browser_data_dir"].replace("'", "''")
        ps = (
            f"$app = @(Get-CimInstance Win32_Process -Filter \"Name='{exe_name}'\" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessId); "
            f"$cli = @(Get-CimInstance Win32_Process -Filter \"Name='{cli_name}'\" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ProcessId); "
            f"$br = @(Get-CimInstance Win32_Process -Filter \"Name='chrome.exe' OR Name='msedge.exe' OR Name='brave.exe'\" -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.CommandLine -like '*{bdir_pat}*' }} | Select-Object -ExpandProperty ProcessId); "
            f"$wd = @(Get-CimInstance Win32_Process -Filter \"Name='python.exe' OR Name='pythonw.exe' OR Name='SBClaude.exe'\" -ErrorAction SilentlyContinue | "
            f"Where-Object {{ ($_.CommandLine -like '*slot_watchdog.py*' -or $_.CommandLine -like '*--internal-slot_watchdog*') -and $_.CommandLine -like '*--slot {slot_id}*' -and $_.CommandLine -notlike '*--launch-cli*' }} | Select-Object -ExpandProperty ProcessId); "
            f"Write-Output ('APP|' + ($app -join ',')); "
            f"Write-Output ('CLI|' + ($cli -join ',')); "
            f"Write-Output ('BR|' + ($br -join ',')); "
            f"Write-Output ('WD|' + ($wd -join ','))"
        )
        try:
            res = platform_util.run_quiet(["powershell.exe", "-NoProfile", "-Command", ps], timeout=6)
        except Exception:
            return {"app": [], "cli": [], "browser": [], "watchdog": []}
        out = {"app": [], "cli": [], "browser": [], "watchdog": []}
        for ln in res.stdout.splitlines():
            if ln.startswith("APP|"):
                out["app"] = [int(x) for x in ln.split("|", 1)[1].split(",") if x.strip().isdigit()]
            elif ln.startswith("CLI|"):
                out["cli"] = [int(x) for x in ln.split("|", 1)[1].split(",") if x.strip().isdigit()]
            elif ln.startswith("BR|"):
                out["browser"] = [int(x) for x in ln.split("|", 1)[1].split(",") if x.strip().isdigit()]
            elif ln.startswith("WD|"):
                out["watchdog"] = [int(x) for x in ln.split("|", 1)[1].split(",") if x.strip().isdigit()]
        return out

    # macOS / POSIX
    out = {"app": [], "cli": [], "browser": [], "watchdog": []}
    try:
        res = platform_util.run_quiet(["ps", "-axo", "pid=,command="], timeout=5)
        for ln in res.stdout.splitlines():
            parts = ln.strip().split(None, 1)
            if len(parts) < 2 or not parts[0].isdigit():
                continue
            pid, cmd = int(parts[0]), parts[1]
            if paths["user_data_dir"] in cmd and "Claude" in cmd:
                out["app"].append(pid)
            elif paths["cli_exe_path"] in cmd:
                out["cli"].append(pid)
            elif paths["browser_data_dir"] in cmd:
                out["browser"].append(pid)
            elif ("slot_watchdog.py" in cmd or "--internal-slot_watchdog" in cmd) and f"--slot {slot_id}" in cmd and "--launch-cli" not in cmd:
                out["watchdog"].append(pid)
    except Exception:
        pass
    return out


def is_slot_running(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> dict:
    pids = _list_slot_pids(slot_id, slots_dir)
    return {
        "running": len(pids["app"]) > 0,
        "cli_running": len(pids["cli"]) > 0,
        "browser_running": len(pids["browser"]) > 0,
        "any_running": bool(pids["app"] or pids["cli"] or pids["browser"] or pids["watchdog"]),
        "watchdog_alive": len(pids["watchdog"]) > 0,
        "app_pids": pids["app"],
        "cli_pids": pids["cli"],
        "browser_pids": pids["browser"],
        "watchdog_pids": pids["watchdog"],
    }


def focus_slot_window(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> bool:
    if platform_util.IS_MACOS:
        pids = _list_slot_pids(slot_id, slots_dir)["app"]
        if not pids:
            return False
        res = platform_util.run_quiet(
            ["osascript", "-e", f'tell application "System Events" to set frontmost of first process whose unix id is {int(pids[0])} to true'],
            timeout=4,
        )
        return res.returncode == 0
    if not platform_util.IS_WINDOWS:
        return False
    from ctypes import wintypes
    pids = set(_list_slot_pids(slot_id, slots_dir)["app"])
    if not pids:
        return False
    user32 = ctypes.windll.user32
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    found: list[int] = []

    def _cb(hwnd, _lp):
        if not user32.IsWindowVisible(hwnd):
            return True
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value in pids and user32.GetWindowTextLengthW(hwnd) > 0:
            found.append(hwnd)
            return False
        return True

    user32.EnumWindows(WNDENUMPROC(_cb), 0)
    if not found:
        return False
    hwnd = found[0]
    if user32.IsIconic(hwnd):
        user32.ShowWindow(hwnd, 9)
    user32.SetForegroundWindow(hwnd)
    return True


def stop_slot_processes(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> dict:
    pids = _list_slot_pids(slot_id, slots_dir)
    killed = 0
    for pid in pids["app"] + pids["cli"] + pids["browser"]:
        if platform_util.kill_pid_tree(pid):
            killed += 1
    for pid in pids["watchdog"]:
        if pid != os.getpid() and platform_util.kill_pid_tree(pid):
            killed += 1
    paths = config.slot_paths(slot_id, slots_dir)
    if os.path.isfile(paths["watchdog_state_path"]):
        try:
            with open(paths["watchdog_state_path"], "r", encoding="utf-8") as f:
                st = json.load(f)
            mpid = st.get("mihomo_pid")
            if isinstance(mpid, int) and mpid > 0 and platform_util.kill_pid_tree(mpid):
                killed += 1
        except Exception:
            pass
    slot_guard.append_slot_log(slot_id, f"[Stop] 已停止本槽位进程 (terminated={killed})", "INFO", slots_dir)
    return {"ok": True, "terminated": killed}


def build_slot_process_env(slot: dict, slots_dir: str = config.SLOTS_DIR) -> dict[str, str]:
    paths = config.slot_paths(slot["id"], slots_dir)
    env = os.environ.copy()
    env.update(slot_guard.required_slot_env(slot, slots_dir=slots_dir))
    # Prepend slots/<id>/bin to PATH so typing `claude` inside a protected terminal ALWAYS resolves to this slot's locked shim
    env["PATH"] = paths["bin_dir"] + os.pathsep + env.get("PATH", "")
    if platform_util.IS_WINDOWS:
        env["APPDATA"] = paths["appdata_dir"]
        env["LOCALAPPDATA"] = paths["localappdata_dir"]
        env["TEMP"] = paths["temp_dir"]
        env["TMP"] = paths["temp_dir"]
    else:
        env["TMPDIR"] = paths["temp_dir"]
        env["XDG_CONFIG_HOME"] = paths["profile_dir"]
    return env


def build_desktop_args(slot: dict, slots_dir: str = config.SLOTS_DIR, extra_args: list[str] | None = None) -> list[str]:
    paths = config.slot_paths(slot["id"], slots_dir)
    port = int(slot["local_port"])
    lang = str(slot.get("lang") or "en-US")
    args = [
        paths["exe_path"],
        f"--user-data-dir={paths['user_data_dir']}",
        f"--proxy-server=http://127.0.0.1:{port}",
        "--proxy-bypass-list=127.0.0.1;localhost",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        "--disable-quic",
        f"--lang={lang}",
        f"--accept-lang={lang},en",
    ]
    if extra_args:
        args.extend(extra_args)
    return args


def deliver_claude_uri(slot: dict, uri: str, slots_dir: str = config.SLOTS_DIR) -> dict:
    clean_uri = str(uri or "").strip()
    if not clean_uri.lower().startswith("claude://") or len(clean_uri) > 8192 or any(c in clean_uri for c in ("\r", "\n", "\x00")):
        raise ValueError("仅接受有效的 claude:// 官方回调链接")
    if not is_slot_running(slot["id"], slots_dir)["running"]:
        raise RuntimeError("请先启动该槽位桌面端，再投递登录链接")
    paths = config.slot_paths(slot["id"], slots_dir)
    orig_reg = read_claude_uri_reg()
    args = build_desktop_args(slot, slots_dir=slots_dir, extra_args=[clean_uri])
    env = build_slot_process_env(slot, slots_dir=slots_dir)
    subprocess.Popen(args, cwd=paths["desktop_dir"], env=env)
    time.sleep(0.8)
    _restore_claude_uri_if_needed(orig_reg, paths["root"], slot["id"], slots_dir)
    focus_slot_window(slot["id"], slots_dir)
    slot_guard.append_slot_log(slot["id"], "[OAuth] 已定向投递 claude:// 回调链接", "OK", slots_dir)
    return {"ok": True}


def _start_power_watcher(on_suspend_cb, on_resume_cb=None):
    if not platform_util.IS_WINDOWS:
        return None
    from ctypes import wintypes

    def _loop():
        WM_POWERBROADCAST, PBT_APMSUSPEND = 0x0218, 0x0004
        PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC = 0x0007, 0x0012
        user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = LRESULT

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HANDLE),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HANDLE),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR),
            ]

        def _proc(hwnd, msg, wparam, lparam):
            if msg == WM_POWERBROADCAST:
                if wparam == PBT_APMSUSPEND:
                    on_suspend_cb()
                elif wparam in (PBT_APMRESUMESUSPEND, PBT_APMRESUMEAUTOMATIC) and on_resume_cb is not None:
                    on_resume_cb()
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        cb = WNDPROC(_proc)
        try:
            hinst = kernel32.GetModuleHandleW(None)
            cls = f"SBClaudePower_{os.getpid()}"
            wc = WNDCLASSW()
            wc.lpfnWndProc, wc.hInstance, wc.lpszClassName = cb, hinst, cls
            user32.RegisterClassW(ctypes.byref(wc))
            hwnd = user32.CreateWindowExW(0, cls, cls, 0, 0, 0, 0, 0, None, None, hinst, None)
            if not hwnd:
                return
            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            pass

    th = threading.Thread(target=_loop, daemon=True)
    th.start()
    return th


def build_windows_cli_cmd(slot: dict, cli_exe_path: str) -> str:
    """Build cmd.exe /k launch string with ZERO shell metacharacters (no '>' redirection!)."""
    sid = config.validate_slot_id(slot["id"])
    port = int(slot["local_port"])
    exit_ip = str(slot["expected_exit_ip"])
    title = f"SBClaude CLI [{sid}] 127.0.0.1:{port} to {exit_ip}"
    return f'title {title} && echo [SBClaude] Slot={sid} Proxy=127.0.0.1:{port} ExitIP={exit_ip} && "{cli_exe_path}"'


def _notify_user_and_open_panel(title: str, message: str) -> None:
    """Visible alert + auto-open protection dashboard when a silent desktop shortcut is blocked."""
    url = f"http://{config.PANEL_HOST}:{config.PANEL_PORT}/"
    try:
        if not slot_guard.is_local_port_open(config.PANEL_PORT, timeout=0.4):
            subprocess.Popen(platform_util.build_internal_cmd("panel_server"), cwd=config.REPO_ROOT)
        else:
            platform_util.open_app_window(url)
    except Exception:
        pass
    try:
        if platform_util.IS_WINDOWS:
            ctypes.windll.user32.MessageBoxW(None, message, title, 0x30)
        elif platform_util.IS_MACOS:
            safe_msg = message.replace("\\", "\\\\").replace('"', '\\"')
            safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
            platform_util.run_quiet(["osascript", "-e", f'display dialog "{safe_msg}" buttons {{"好"}} default button 1 with icon caution with title "{safe_title}"'], timeout=8)
    except Exception:
        pass


def seed_isolated_browser_prefs(slot: dict, slots_dir: str = config.SLOTS_DIR) -> str:
    """Pre-seed isolated Chromium/Edge Default/Preferences to disable WebRTC non-proxied UDP, DNS prefetch, and geolocation."""
    paths = config.slot_paths(slot["id"], slots_dir)
    default_dir = os.path.join(paths["browser_data_dir"], "Default")
    os.makedirs(default_dir, exist_ok=True)
    pref_path = os.path.join(default_dir, "Preferences")
    prefs: dict = {}
    if os.path.isfile(pref_path):
        try:
            with open(pref_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                prefs = loaded
        except Exception:
            prefs = {}
    lang = str(slot.get("lang") or "en-US")
    prefs.setdefault("intl", {})["accept_languages"] = f"{lang},en"
    webrtc = prefs.setdefault("webrtc", {})
    webrtc["ip_handling_policy"] = "disable_non_proxied_udp"
    webrtc["multiple_routes_enabled"] = False
    webrtc["nonproxied_udp_enabled"] = False
    prefs.setdefault("dns_prefetching", {})["enabled"] = False
    prefs.setdefault("translate", {})["enabled"] = False
    cvals = prefs.setdefault("profile", {}).setdefault("default_content_setting_values", {})
    cvals["geolocation"] = 2
    cvals["notifications"] = 2
    with open(pref_path, "w", encoding="utf-8") as f:
        json.dump(prefs, f, ensure_ascii=False, indent=2)
    return pref_path


def build_isolated_browser_args(
    slot: dict,
    browser_exe: str,
    url: str = "https://claude.ai",
    *,
    slots_dir: str = config.SLOTS_DIR,
) -> list[str]:
    """Build hardened Chromium/Edge CLI args for lightweight per-slot session/network/DNS/WebRTC isolation.

    Note: Isolates cookies, storage, proxy route, remote DNS, WebRTC, QUIC, sync & extensions;
    does NOT forge hardware Canvas/WebGL fingerprints (recommend AdsPower for high-value multi-account setups).
    """
    paths = config.slot_paths(slot["id"], slots_dir)
    port = int(slot["local_port"])
    lang = str(slot.get("lang") or "en-US")
    clean_url = str(url or "https://claude.ai").strip() or "https://claude.ai"
    if not clean_url.lower().startswith(("https://", "http://")):
        raise ValueError("仅允许在隔离浏览器中打开 http:// 或 https:// 链接")
    return [
        browser_exe,
        f"--user-data-dir={paths['browser_data_dir']}",
        f"--proxy-server=http://127.0.0.1:{port}",
        "--proxy-bypass-list=127.0.0.1;localhost",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        "--disable-quic",
        "--disable-features=AsyncDns,DnsOverHttps",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        f"--lang={lang}",
        f"--accept-lang={lang},en",
        clean_url,
    ]


def launch_slot_isolated_browser(
    slot: dict,
    url: str = "https://claude.ai",
    *,
    slots_json: str = config.SLOTS_JSON,
    slots_dir: str = config.SLOTS_DIR,
) -> dict:
    """Fail-Closed launcher for a slot's lightweight isolated Chromium/Edge login browser."""
    sid = slot["id"]
    port = int(slot["local_port"])
    browser_exe = platform_util.find_chromium_browser_exe()
    if not browser_exe:
        raise RuntimeError("未检测到本机 Chrome / Edge / Brave 浏览器，请先安装或使用 AdsPower")

    lk = slot_guard.get_lock_state(sid, slots_dir)
    if lk["locked"]:
        raise RuntimeError(f"槽位已拉闸锁定：{lk['reason']}，请先复检解锁")

    if not slot_guard.is_local_port_open(port, timeout=0.5):
        if slot.get("mode") == "external":
            raise RuntimeError(f"外部代理端口 127.0.0.1:{port} 未监听")
        kwargs: dict = {"cwd": config.REPO_ROOT}
        if platform_util.IS_WINDOWS:
            kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        subprocess.Popen(
            platform_util.build_internal_cmd("slot_watchdog", ["--slot", sid, "--guard-only", "--slots-json", slots_json, "--slots-dir", slots_dir]),
            **kwargs,
        )
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            if slot_guard.is_local_port_open(port, timeout=0.4):
                break
            time.sleep(0.25)
        if not slot_guard.is_local_port_open(port, timeout=0.5):
            raise RuntimeError(f"独立代理端口 127.0.0.1:{port} 启动超时")

    probe = slot_guard.probe_exit_ip_via_local_port(port, timeout=10.0)
    if not probe.get("ok") or probe.get("ip") != slot["expected_exit_ip"]:
        raise RuntimeError(f"打开隔离浏览器前出口校验失败: {probe.get('error') or probe.get('ip')}")

    seed_isolated_browser_prefs(slot, slots_dir=slots_dir)
    args = build_isolated_browser_args(slot, browser_exe, url=url, slots_dir=slots_dir)
    env = build_slot_process_env(slot, slots_dir=slots_dir)
    kwargs = {"env": env}
    if platform_util.IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0)
    subprocess.Popen(args, **kwargs)
    slot_guard.append_slot_log(sid, f"[Browser] 已启动本槽位轻量隔离登录浏览器 ({os.path.basename(browser_exe)}, exit={probe['ip']})", "OK", slots_dir)
    return {
        "ok": True,
        "browser": os.path.basename(browser_exe),
        "exit_ip": probe["ip"],
        "proxy": f"http://127.0.0.1:{port}",
        "message": f"已通过独立出口 {probe['ip']} 启动轻量隔离浏览器（仅会话/IP/DNS/WebRTC隔离，多号仍建议搭配 AdsPower）",
    }


def launch_slot_cli_terminal(slot: dict, cwd: str, *, slots_json: str = config.SLOTS_JSON, slots_dir: str = config.SLOTS_DIR) -> dict:
    sid = slot["id"]
    port = int(slot["local_port"])
    paths = config.slot_paths(sid, slots_dir)
    work_dir = str(cwd or "").strip() or os.path.expanduser("~")
    if not os.path.isdir(work_dir):
        raise ValueError(f"工作目录不存在: {work_dir}")
    if not os.path.isfile(paths["cli_exe_path"]):
        slot_guard.provision_slot_cli(slot, slots_dir=slots_dir)

    fw = slot_guard.check_slot_firewall(sid, port, slots_dir)
    if not fw["ok"]:
        raise RuntimeError(f"Fail-Closed 拦截：请先施加防火墙死锁 ({fw['summary']})")
    lk = slot_guard.get_lock_state(sid, slots_dir)
    if lk["locked"]:
        raise RuntimeError(f"槽位已拉闸锁定：{lk['reason']}")

    if not slot_guard.is_local_port_open(port, timeout=0.5):
        if slot.get("mode") == "external":
            raise RuntimeError(f"外部代理端口 127.0.0.1:{port} 未监听")
        kwargs = {}
        if platform_util.IS_WINDOWS:
            kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        subprocess.Popen(
            platform_util.build_internal_cmd("slot_watchdog", ["--slot", sid, "--guard-only", "--slots-json", slots_json, "--slots-dir", slots_dir]),
            cwd=config.REPO_ROOT,
            **kwargs,
        )
        deadline = time.monotonic() + 12.0
        while time.monotonic() < deadline:
            if slot_guard.is_local_port_open(port, timeout=0.4):
                break
            time.sleep(0.25)
        if not slot_guard.is_local_port_open(port, timeout=0.5):
            raise RuntimeError(f"独立代理端口 127.0.0.1:{port} 启动超时")

    probe = slot_guard.probe_exit_ip_via_local_port(port, timeout=10.0)
    if not probe.get("ok") or probe.get("ip") != slot["expected_exit_ip"]:
        raise RuntimeError(f"出口复查失败: {probe.get('error') or probe.get('ip')}")

    slot_guard.heal_slot_settings_env(slot, slots_dir=slots_dir)
    env = build_slot_process_env(slot, slots_dir=slots_dir)
    if platform_util.IS_WINDOWS:
        cmd_line = build_windows_cli_cmd(slot, paths["cli_exe_path"])
        subprocess.Popen(["cmd.exe", "/k", cmd_line], cwd=work_dir, env=env, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10))
    else:
        # macOS Terminal.app launch with safely quoted isolated env script (prepend slot bin to PATH)
        helper = os.path.join(paths["temp_dir"], "open-cli.command")
        exports = "\n".join(f"export {k}={shlex.quote(str(v))}" for k, v in slot_guard.required_slot_env(slot, slots_dir=slots_dir).items())
        with open(helper, "w", encoding="utf-8", newline="\n") as f:
            f.write(
                f"#!/usr/bin/env bash\n{exports}\n"
                f"export PATH={shlex.quote(paths['bin_dir'])}:\"$PATH\"\n"
                f"cd {shlex.quote(work_dir)}\nexec {shlex.quote(paths['cli_exe_path'])}\n"
            )
        os.chmod(helper, 0o755)
        subprocess.Popen(["open", "-a", "Terminal", helper])

    slot_guard.append_slot_log(sid, f"[CLI] 已启动受保护 Claude Code 终端 ({paths['cli_exe_name']}, cwd={work_dir})", "OK", slots_dir)
    return {"ok": True, "cli_exe": paths["cli_exe_name"], "cwd": work_dir}


def _is_pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    if platform_util.IS_WINDOWS:
        try:
            r = platform_util.run_quiet(["tasklist", "/FI", f"PID eq {int(pid)}", "/NH"], timeout=4)
            return str(int(pid)) in (r.stdout or "")
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def _cleanup_stale_orphan_mihomo(slot_id: str, slots_dir: str) -> bool:
    """If a previous watchdog crashed leaving its child cg-mihomo holding the slot port, reclaim it safely."""
    st_path = config.slot_paths(slot_id, slots_dir)["watchdog_state_path"]
    if not os.path.isfile(st_path):
        return False
    try:
        with open(st_path, "r", encoding="utf-8") as f:
            st = json.load(f)
        wd_pid = int(st.get("watchdog_pid") or 0)
        mh_pid = int(st.get("mihomo_pid") or 0)
        if mh_pid > 0 and (not _is_pid_alive(wd_pid)) and _is_pid_alive(mh_pid):
            platform_util.kill_pid_tree(mh_pid)
            time.sleep(0.35)
            slot_guard.append_slot_log(slot_id, f"[Watchdog] 自动回收上次异常残留的孤儿 Mihomo (PID={mh_pid})", "WARN", slots_dir)
            return True
    except Exception:
        pass
    return False


def run_slot_watchdog(
    slot_id: str,
    *,
    slots_json: str = config.SLOTS_JSON,
    slots_dir: str = config.SLOTS_DIR,
    guard_only: bool = False,
    uri_arg: str = "",
) -> int:
    store = config.SlotStore(slots_json)
    all_slots = store.list_slots()
    slot = store.get(slot_id)
    if not slot:
        return 1
    sid = slot["id"]
    port = int(slot["local_port"])
    mode = str(slot.get("mode") or "mihomo").lower()
    paths = config.slot_paths(sid, slots_dir)

    rt_now = is_slot_running(sid, slots_dir)
    if not guard_only and rt_now["running"]:
        if uri_arg and uri_arg.lower().startswith("claude://"):
            deliver_claude_uri(slot, uri_arg, slots_dir)
        else:
            focus_slot_window(sid, slots_dir)
        return 0
    if guard_only and rt_now["watchdog_alive"] and slot_guard.is_local_port_open(port, timeout=0.4):
        return 0

    proxy_srv: SlotProxyServer | None = None
    proxy_thread: threading.Thread | None = None
    mihomo_runner: slot_mihomo.ManagedMihomoProcess | None = None
    immediate_ip_check = threading.Event()

    if mode in ("mihomo", "bridge") and slot_guard.is_local_port_open(port, timeout=0.4):
        _cleanup_stale_orphan_mihomo(sid, slots_dir)
        if slot_guard.is_local_port_open(port, timeout=0.4):
            slot_guard.append_slot_log(sid, f"[Watchdog] 端口 127.0.0.1:{port} 已被占用，拒绝启动", "ERROR", slots_dir)
            return 2

    if mode == "mihomo":
        mihomo_runner = slot_mihomo.ManagedMihomoProcess(
            port,
            store.decrypt_upstream(slot),
            paths["mihomo_dir"],
            enable_local_telemetry=True,
        )
        mihomo_runner.start(wait_timeout=8.0)
        slot_guard.append_slot_log(sid, f"[Watchdog] 独立轻量 Mihomo 已上线 127.0.0.1:{port}", "OK", slots_dir)
    elif mode == "bridge":
        proxy_srv = SlotProxyServer(
            port,
            store.decrypt_upstream(slot),
            on_upstream_error=lambda _m: immediate_ip_check.set(),
            route_hits_path=paths["route_hits_path"],
        )
        proxy_thread = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.4}, daemon=True)
        proxy_thread.start()
        slot_guard.append_slot_log(sid, f"[Watchdog] 内置本地转发器已上线 127.0.0.1:{port}", "OK", slots_dir)

    try:
        prefs_path = os.path.join(os.path.dirname(os.path.abspath(slots_json)), "app_prefs.json")
        strict_on = bool(config.load_prefs(prefs_path).get("strict_mode"))
        gate = slot_guard.run_six_dim_gate(slot, all_slots, slots_dir=slots_dir, require_firewall=True, strict_mode=strict_on)
        if not gate["ok"]:
            failed = [f"{d['title']}:{d['summary']}" for d in gate["dims"] if not d["ok"]]
            slot_guard.append_slot_log(sid, f"[Gate] 门禁拦截 -> {' | '.join(failed)}", "ERROR", slots_dir)
            return 3

        slot_guard.ensure_claude_code_blocker_file(paths["user_data_dir"])
        orig_uri_reg = read_claude_uri_reg()
        proc = None
        err_fp = None
        if not guard_only:
            extra = [uri_arg] if (uri_arg and uri_arg.lower().startswith("claude://")) else None
            args = build_desktop_args(slot, slots_dir=slots_dir, extra_args=extra)
            env = build_slot_process_env(slot, slots_dir=slots_dir)
            err_fp = open(paths["stderr_log_path"], "wb")
            proc = subprocess.Popen(args, cwd=paths["desktop_dir"], env=env, stderr=err_fp)

        with open(paths["watchdog_state_path"], "w", encoding="utf-8") as f:
            json.dump(
                {
                    "slot_id": sid,
                    "watchdog_pid": os.getpid(),
                    "desktop_pid": proc.pid if proc else None,
                    "mihomo_pid": mihomo_runner.proc.pid if (mihomo_runner and mihomo_runner.proc) else None,
                    "mihomo_ctrl_port": mihomo_runner.ctrl_port if mihomo_runner else 0,
                    "mihomo_ctrl_secret": mihomo_runner.ctrl_secret if mihomo_runner else "",
                    "local_port": port,
                    "mode": mode,
                    "guard_only": guard_only,
                    "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                },
                f,
                ensure_ascii=False,
                indent=2,
            )
        slot_guard.append_slot_log(sid, f"[Watchdog] 受保护启动完成 (port={port}, exit={slot['expected_exit_ip']})", "OK", slots_dir)

        shutdown_flag = threading.Event()

        def _emergency(reason: str, lock: bool = True) -> None:
            if shutdown_flag.is_set():
                return
            shutdown_flag.set()
            if proc is not None:
                platform_util.kill_pid_tree(proc.pid)
            for cpid in _list_slot_pids(sid, slots_dir)["cli"] + _list_slot_pids(sid, slots_dir)["browser"]:
                platform_util.kill_pid_tree(cpid)
            if proxy_srv is not None:
                proxy_srv.shutdown_and_sever()
            if mihomo_runner is not None:
                mihomo_runner.stop()
            if lock:
                slot_guard.set_lock_state(sid, True, reason, slots_dir=slots_dir)
            slot_guard.append_slot_log(sid, f"[Emergency] {reason} -> 已强杀并切断代理", "ERROR", slots_dir)

        _start_power_watcher(
            lambda: _emergency("系统即将休眠/合盖，已安全关闭本槽位", lock=False),
            lambda: _emergency("休眠唤醒后安全清理残留连接", lock=False),
        )

        port_fail = ip_fail = idle_ticks = tick = 0
        last_route_ip = platform_util.get_local_route_ip()
        last_wall = time.time()
        try:
            while not shutdown_flag.is_set():
                tick += 1
                now_wall = time.time()
                if tick > 1 and (now_wall - last_wall) > 25.0:
                    _emergency(f"检测到系统休眠/合盖唤醒（时钟跳变 {int(now_wall - last_wall)}s），已安全清理防泄流", lock=False)
                    break
                last_wall = now_wall

                cur_route = platform_util.get_local_route_ip()
                if last_route_ip and cur_route and cur_route != last_route_ip:
                    _emergency(f"检测到网络/网卡切换 ({last_route_ip} -> {cur_route})，已安全关闭防泄流", lock=False)
                    break
                if cur_route:
                    last_route_ip = cur_route

                if proc is not None and proc.poll() is not None:
                    if not _list_slot_pids(sid, slots_dir)["cli"]:
                        slot_guard.append_slot_log(sid, f"[Watchdog] 桌面端已退出 (Exit={proc.returncode})", "INFO", slots_dir)
                        break
                    proc = None
                    guard_only = True

                if guard_only and tick > 10:
                    st_chk = _list_slot_pids(sid, slots_dir)
                    if not st_chk["app"] and not st_chk["cli"] and not st_chk["browser"]:
                        idle_ticks += 1
                        if idle_ticks >= 10:
                            break
                    else:
                        idle_ticks = 0

                if mihomo_runner is not None and (mihomo_runner.proc is None or mihomo_runner.proc.poll() is not None):
                    _emergency("本槽位独立 Mihomo 内核意外退出")
                    break

                if tick in (1, 2, 4) or tick % 20 == 0:
                    _restore_claude_uri_if_needed(orig_uri_reg, paths["root"], sid, slots_dir)

                # macOS real-time active lsof leak guard: immediately kill + lock if any non-slot-port TCP or UDP socket appears
                if platform_util.IS_MACOS and (tick % 10 == 0):
                    import slot_audit
                    live = slot_audit.query_slot_live_connections(sid, port, slots_dir)
                    if live.get("running") and (live.get("unsafe_count", 0) > 0 or live.get("udp_count", 0) > 0):
                        bad = [c.get("remote") for c in live.get("connections", []) if not c.get("safe")][:3]
                        _emergency(f"macOS 实时抓流检测到非专属端口外连或 UDP ({bad})")
                        break

                if slot_guard.is_local_port_open(port, timeout=1.0):
                    port_fail = 0
                    # Poll every ~30s normally, retry every ~3s on transient timeout, or immediately on upstream error
                    due = (tick % 20 == 0) or (ip_fail > 0 and tick % 2 == 0) or immediate_ip_check.is_set()
                    if due:
                        immediate_ip_check.clear()
                        probe = slot_guard.probe_exit_ip_via_local_port(port, timeout=10.0)
                        got_ip = probe.get("ip")
                        if probe.get("ok") and got_ip == slot["expected_exit_ip"]:
                            ip_fail = 0
                        elif got_ip and got_ip != slot["expected_exit_ip"]:
                            # Confirmed real exit IP drift -> immediate 1st-strike Fail-Closed shutdown!
                            _emergency(f"实测出口 IP 漂移 ({got_ip} != 绑定 {slot['expected_exit_ip']})")
                            break
                        else:
                            # Transient timeout/TLS hiccup -> tolerate brief residential jitter (3 strikes ~9s)
                            ip_fail += 1
                            if ip_fail >= 3:
                                _emergency(f"出口探针连续超时或中断 ({probe.get('error') or 'timeout'})")
                                break
                else:
                    port_fail += 1
                    if port_fail >= 2:
                        _emergency(f"专属代理端口 127.0.0.1:{port} 断开")
                        break
                time.sleep(1.5)
        finally:
            if err_fp is not None:
                try:
                    err_fp.close()
                except OSError:
                    pass
            _restore_claude_uri_if_needed(orig_uri_reg, paths["root"], sid, slots_dir)
    finally:
        if proxy_srv is not None:
            proxy_srv.shutdown_and_sever()
        if proxy_thread is not None:
            proxy_thread.join(timeout=2.0)
        if mihomo_runner is not None:
            mihomo_runner.stop()
        try:
            if os.path.isfile(paths["watchdog_state_path"]):
                with open(paths["watchdog_state_path"], "r", encoding="utf-8") as _f:
                    _st = json.load(_f)
                if isinstance(_st, dict):
                    _st["mihomo_ctrl_port"] = 0
                    _st["mihomo_ctrl_secret"] = ""
                    with open(paths["watchdog_state_path"], "w", encoding="utf-8") as _f:
                        json.dump(_st, _f, ensure_ascii=False, indent=2)
        except Exception:
            pass
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SBClaude per-slot watchdog")
    parser.add_argument("--slot", default="")
    parser.add_argument("--launch-default", action="store_true", help="Launch default primary slot (desktop shortcut entry)")
    parser.add_argument("--uri", default="", help="Optional claude:// URI callback argument")
    parser.add_argument("--slots-json", default=config.SLOTS_JSON)
    parser.add_argument("--slots-dir", default=config.SLOTS_DIR)
    parser.add_argument("--guard-only", action="store_true")
    parser.add_argument("--launch-cli", action="store_true")
    parser.add_argument("--cwd", default="")
    args = parser.parse_args()

    store = config.SlotStore(args.slots_json)
    sid = args.slot
    if args.launch_default or not sid:
        default_slot = store.get_default_slot()
        if not default_slot:
            # No slots configured yet -> open the control panel cleanly instead of failing silently
            url = f"http://{config.PANEL_HOST}:{config.PANEL_PORT}/"
            if not slot_guard.is_local_port_open(config.PANEL_PORT, timeout=0.4):
                subprocess.Popen(platform_util.build_internal_cmd("panel_server"), cwd=config.REPO_ROOT)
            else:
                platform_util.open_app_window(url)
            return 0
        sid = default_slot["id"]

    if args.launch_cli:
        slot = store.get(sid)
        if not slot:
            return 1
        launch_slot_cli_terminal(slot, args.cwd, slots_json=args.slots_json, slots_dir=args.slots_dir)
        return 0
    try:
        rc = run_slot_watchdog(sid, slots_json=args.slots_json, slots_dir=args.slots_dir, guard_only=args.guard_only, uri_arg=args.uri)
    except Exception as exc:
        if args.launch_default:
            _notify_user_and_open_panel("SBClaude 安全门禁拦截", f"槽位 {sid} 启动受阻：{exc}\n\n已为您自动打开 SBClaude 保护台排查。")
        return 4
    if rc != 0 and args.launch_default:
        tail = ""
        lp = config.slot_paths(sid, args.slots_dir)["log_path"]
        if os.path.isfile(lp):
            try:
                lines = open(lp, "r", encoding="utf-8", errors="replace").read().splitlines()
                tail = next((x for x in reversed(lines) if "[ERROR]" in x), lines[-1] if lines else "")
            except OSError:
                pass
        _notify_user_and_open_panel(
            "SBClaude 安全门禁拦截",
            f"槽位 {sid} 未通过安全门禁，已阻止裸连启动：\n{tail or f'退出码 {rc}'}\n\n已为您自动打开 SBClaude 保护台处理。",
        )
    return rc


if __name__ == "__main__":
    sys.exit(main())
