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
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse

if sys.version_info < (3, 10):
    _msg = f"SBClaude 需要 Python 3.10+（当前 {sys.version.split()[0]}），请从 python.org 升级后重试。"
    if sys.platform == "win32":
        try:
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
import platform_util
import secret_store
import slot_browser_fp
import slot_guard
import slot_mihomo
from slot_proxy import SlotProxyServer

CLAUDE_URI_ROOT_REG_PATH = r"Software\Classes\claude"
CLAUDE_URI_REG_PATH = r"Software\Classes\claude\shell\open\command"
PENDING_URI_TTL_SEC = 180.0
MACOS_SBCLAUDE_BUNDLE_ID = "com.sbclaude.desktop"


def _macos_read_url_handler(scheme: str = "claude") -> str | None:
    """Query macOS LaunchServices default handler bundle ID for a URL scheme via CoreServices ctypes."""
    if not platform_util.IS_MACOS:
        return None
    try:
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cs = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
        cf.CFStringGetCString.restype = ctypes.c_bool
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cs.LSCopyDefaultHandlerForURLScheme.argtypes = [ctypes.c_void_p]
        cs.LSCopyDefaultHandlerForURLScheme.restype = ctypes.c_void_p

        kCFStringEncodingUTF8 = 0x08000100
        cf_scheme = cf.CFStringCreateWithCString(None, scheme.encode("utf-8"), kCFStringEncodingUTF8)
        if not cf_scheme:
            return None
        try:
            cf_bid = cs.LSCopyDefaultHandlerForURLScheme(cf_scheme)
            if not cf_bid:
                return None
            try:
                buf = ctypes.create_string_buffer(512)
                if cf.CFStringGetCString(cf_bid, buf, len(buf), kCFStringEncodingUTF8):
                    val = buf.value.decode("utf-8", errors="ignore").strip()
                    return val or None
            finally:
                cf.CFRelease(cf_bid)
        finally:
            cf.CFRelease(cf_scheme)
    except Exception:
        return None
    return None


def _macos_set_url_handler(scheme: str = "claude", bundle_id: str = MACOS_SBCLAUDE_BUNDLE_ID) -> tuple[bool, str]:
    """Bind macOS per-user default handler for `claude://` via LaunchServices (only when user clicks Bind)."""
    if not platform_util.IS_MACOS:
        return False, "仅 macOS 支持 LaunchServices 绑定"
    app_candidates = [
        "/Applications/SBClaude.app",
        os.path.expanduser("~/Applications/SBClaude.app"),
    ]
    if not config.IS_FROZEN and not any(os.path.isdir(p) for p in app_candidates):
        return (
            False,
            "macOS 系统级 claude:// 协议接管需要已安装的 SBClaude.app（请下载 DMG 拖入“应用程序”），"
            "或在轻量网页版中直接使用保护台内的「剪贴板一键定向投递」",
        )
    try:
        cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        cs = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cs.LSSetDefaultHandlerForURLScheme.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        cs.LSSetDefaultHandlerForURLScheme.restype = ctypes.c_int32

        kCFStringEncodingUTF8 = 0x08000100
        cf_scheme = cf.CFStringCreateWithCString(None, scheme.encode("utf-8"), kCFStringEncodingUTF8)
        cf_bid = cf.CFStringCreateWithCString(None, bundle_id.encode("utf-8"), kCFStringEncodingUTF8)
        if not cf_scheme or not cf_bid:
            return False, "CoreFoundation 字符串初始化失败"
        try:
            status = int(cs.LSSetDefaultHandlerForURLScheme(cf_scheme, cf_bid))
            if status != 0:
                return False, f"macOS LaunchServices 绑定返回错误码 {status}"
            return True, bundle_id
        finally:
            cf.CFRelease(cf_scheme)
            cf.CFRelease(cf_bid)
    except Exception as exc:
        return False, f"macOS 协议绑定异常: {exc}"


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


def read_claude_uri_binding() -> str | None:
    """Cross-platform reader for the current OS `claude://` protocol handler."""
    if platform_util.IS_WINDOWS:
        return read_claude_uri_reg()
    if platform_util.IS_MACOS:
        return _macos_read_url_handler("claude")
    return None


def bind_claude_uri_to_default_slot() -> tuple[bool, str]:
    """Bind OS `claude://` URI handler to SBClaude's smart anti-cross-account router (Windows HKCU / macOS LaunchServices)."""
    if platform_util.IS_MACOS:
        return _macos_set_url_handler("claude", MACOS_SBCLAUDE_BUNDLE_ID)
    if not platform_util.IS_WINDOWS:
        return False, "当前操作系统不支持自动注册 claude:// 协议"
    import winreg
    if config.IS_FROZEN:
        expected = f'"{sys.executable}" --internal-slot_watchdog --launch-default --uri "%1"'
    else:
        vbs = os.path.join(config.BUNDLE_DIR, "scripts", "windows", "Launch-Desktop-Silent.vbs")
        expected = f'wscript.exe "{vbs}" "%1"'
    # Critical on fresh Windows machines that never installed native Claude:
    # Windows Shell ignores `shell\open\command` unless parent key has `"URL Protocol" = ""`.
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CLAUDE_URI_ROOT_REG_PATH) as rk:
        winreg.SetValueEx(rk, "", 0, winreg.REG_SZ, "URL:Claude Protocol")
        winreg.SetValueEx(rk, "URL Protocol", 0, winreg.REG_SZ, "")
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CLAUDE_URI_REG_PATH) as k:
        winreg.SetValueEx(k, "", 0, winreg.REG_SZ, expected)
    return True, expected


def validate_claude_uri(uri: str) -> str:
    clean = str(uri or "").strip()
    if not clean.lower().startswith("claude://") or len(clean) > 8192 or any(c in clean for c in ("\r", "\n", "\x00")):
        raise ValueError("仅接受有效的 claude:// 官方回调链接")
    return clean


def mask_claude_uri(uri: str) -> str:
    """Return a privacy-safe preview of a `claude://` callback without exposing OAuth tokens/codes."""
    clean = str(uri or "").strip()
    try:
        sp = urllib.parse.urlsplit(clean)
        base = f"{sp.scheme}://{sp.netloc}{sp.path}"
        if sp.query:
            params = urllib.parse.parse_qsl(sp.query, keep_blank_values=True)
            return f"{base}?[已脱敏 {len(params)} 个认证参数]"
        return base if base != "://" else "claude://[已脱敏]"
    except Exception:
        return "claude://[已脱敏]"


def _get_foreground_window_pid() -> int:
    """Return the PID owning the current OS foreground window (best-effort, 0 on failure)."""
    if platform_util.IS_WINDOWS:
        try:
            from ctypes import wintypes
            user32 = ctypes.windll.user32
            hwnd = user32.GetForegroundWindow()
            if not hwnd:
                return 0
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            return int(pid.value or 0)
        except Exception:
            return 0
    if platform_util.IS_MACOS:
        try:
            res = platform_util.run_quiet(
                ["osascript", "-e", 'tell application "System Events" to unix id of first process whose frontmost is true'],
                timeout=1.5,
            )
            txt = (res.stdout or "").strip()
            return int(txt) if (res.returncode == 0 and txt.isdigit()) else 0
        except Exception:
            return 0
    return 0


def detect_foreground_browser_slot(all_slots: list[dict], slots_dir: str = config.SLOTS_DIR) -> str | None:
    """Identify if the OS foreground window provably belongs to a specific slot's SBClaude isolated browser."""
    fg_pid = _get_foreground_window_pid()
    if fg_pid <= 0:
        return None
    _invalidate_proc_cache()
    for s in all_slots:
        sid = str(s.get("id") or "")
        if not sid:
            continue
        pids = _list_slot_pids(sid, slots_dir)
        if fg_pid in (pids.get("browser") or []):
            return sid
    return None


def decide_claude_uri_route(
    all_slots: list[dict],
    *,
    slots_dir: str = config.SLOTS_DIR,
    default_slot_id: str = "",
    fg_browser_slot: str | None = None,
    runtime_map: dict[str, dict] | None = None,
) -> dict:
    """Fail-Closed anti-cross-account smart routing decision for incoming `claude://` callbacks.

    Returns dict with `action` in:
      - 'open_panel': no slots exist yet
      - 'auto_deliver': provably unambiguous target slot whose desktop app is already running
      - 'auto_launch': single-slot setup whose desktop app is stopped (will go through full 6-dim gate)
      - 'intercept_pick': multi-slot ambiguity -> stage encrypted one-time URI and open 1-click picker modal
    """
    valid_ids = [str(s["id"]) for s in all_slots if s.get("id")]
    if not valid_ids:
        return {
            "action": "open_panel",
            "slot_id": "",
            "recommended_slot_id": "",
            "recommended_reason": "",
            "reason": "尚未创建任何隔离账号槽位，请先在保护台新建槽位",
            "running_slots": [],
            "browser_slots": [],
        }

    rt_map: dict[str, dict] = {}
    if runtime_map is not None:
        rt_map = runtime_map
    else:
        _invalidate_proc_cache()
        for sid in valid_ids:
            rt_map[sid] = is_slot_running(sid, slots_dir)

    running_desktop = [sid for sid in valid_ids if bool((rt_map.get(sid) or {}).get("running"))]
    running_browsers = [sid for sid in valid_ids if bool((rt_map.get(sid) or {}).get("browser_running"))]
    fg_sid = fg_browser_slot if (fg_browser_slot in valid_ids) else None

    if len(valid_ids) == 1:
        sole = valid_ids[0]
        is_run = sole in running_desktop
        return {
            "action": "auto_deliver" if is_run else "auto_launch",
            "slot_id": sole,
            "recommended_slot_id": sole,
            "recommended_reason": "单槽位环境自动精准匹配",
            "reason": "单槽位环境，自动通过安全门禁路由",
            "running_slots": running_desktop,
            "browser_slots": running_browsers,
        }

    # Multi-slot setup: strict Fail-Closed anti-cross-account rules
    if fg_sid:
        if fg_sid in running_desktop:
            return {
                "action": "auto_deliver",
                "slot_id": fg_sid,
                "recommended_slot_id": fg_sid,
                "recommended_reason": "前台窗口确认为该槽位的内置隔离指纹浏览器",
                "reason": f"检测到前台活动窗口属于槽位 {fg_sid} 的内置隔离指纹浏览器且其桌面端运行中，精准直投",
                "running_slots": running_desktop,
                "browser_slots": running_browsers,
            }
        # Foreground isolated browser belongs to a stopped desktop slot -> NEVER deliver to another running slot!
        return {
            "action": "intercept_pick",
            "slot_id": "",
            "recommended_slot_id": fg_sid,
            "recommended_reason": f"检测到回调来自「{fg_sid}」的内置隔离指纹浏览器，但该槽位桌面端尚未启动",
            "reason": "回调来源隔离浏览器对应的槽位桌面端未启动，已拦截防串号，请确认后过门禁启动并投递",
            "running_slots": running_desktop,
            "browser_slots": running_browsers,
        }

    if len(running_desktop) == 1:
        sole_run = running_desktop[0]
        other_browsers = [b for b in running_browsers if b != sole_run]
        if not other_browsers:
            return {
                "action": "auto_deliver",
                "slot_id": sole_run,
                "recommended_slot_id": sole_run,
                "recommended_reason": "当前仅该槽位桌面端在运行",
                "reason": f"多槽位环境下仅槽位 {sole_run} 桌面端运行中且无其他槽位隔离浏览器冲突，精准直投",
                "running_slots": running_desktop,
                "browser_slots": running_browsers,
            }
        # Another slot's isolated browser is running -> ambiguous, refuse to guess!
        rec_sid = other_browsers[0] if len(other_browsers) == 1 else ""
        rec_why = (
            f"检测到槽位「{rec_sid}」的内置隔离指纹浏览器正在运行，但运行中桌面端为「{sole_run}」，请确认归属防串号"
            if rec_sid
            else "检测到多个槽位的内置隔离浏览器与桌面端交叉运行，请手动确认归属防串号"
        )
        return {
            "action": "intercept_pick",
            "slot_id": "",
            "recommended_slot_id": rec_sid,
            "recommended_reason": rec_why,
            "reason": "检测到在运桌面端与其他槽位隔离浏览器交叉存在，已拦截防串号",
            "running_slots": running_desktop,
            "browser_slots": running_browsers,
        }

    # 0 running desktops OR >=2 running desktops without provable foreground isolated-browser match
    rec_sid = ""
    rec_why = ""
    if len(running_browsers) == 1:
        rec_sid = running_browsers[0]
        rec_why = f"当前仅槽位「{rec_sid}」的内置隔离指纹浏览器在运行（建议核对后投递）"
    elif default_slot_id and default_slot_id in running_desktop:
        rec_sid = default_slot_id
        rec_why = "当前多个槽位桌面端并行运行（已标出默认主槽位供参考，请务必核对账号防串号）"
    return {
        "action": "intercept_pick",
        "slot_id": "",
        "recommended_slot_id": rec_sid,
        "recommended_reason": rec_why or "当前多槽位并行或均未启动桌面端，为防 OAuth 串号请手动选择目标槽位",
        "reason": "多槽位歧义场景，Fail-Closed 拦截并交由用户一键确认目标槽位",
        "running_slots": running_desktop,
        "browser_slots": running_browsers,
    }


def pending_uri_file_path(data_root: str = config.DATA_ROOT) -> str:
    return os.path.join(data_root, "runtime", "pending-uri.enc")


def stage_pending_claude_uri(uri: str, decision: dict, *, data_root: str = config.DATA_ROOT) -> dict:
    """Encrypt and atomically stage an intercepted `claude://` URI (0o600, zero plaintext on disk) for panel pickup."""
    clean_uri = validate_claude_uri(uri)
    now = time.time()
    payload = {
        "id": secrets.token_hex(8),
        "uri": clean_uri,
        "uri_preview": mask_claude_uri(clean_uri),
        "created_at": now,
        "ttl_sec": int(PENDING_URI_TTL_SEC),
        "recommended_slot_id": str(decision.get("recommended_slot_id") or ""),
        "recommended_reason": str(decision.get("recommended_reason") or ""),
        "reason": str(decision.get("reason") or ""),
        "running_slots": list(decision.get("running_slots") or []),
        "browser_slots": list(decision.get("browser_slots") or []),
    }
    enc = secret_store.encrypt_secret(json.dumps(payload, ensure_ascii=False), key_hint="pending-claude-uri")
    out_path = pending_uri_file_path(data_root)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp_path = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(enc)
    if not platform_util.IS_WINDOWS:
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
    os.replace(tmp_path, out_path)
    meta = dict(payload)
    meta.pop("uri", None)
    return meta


def consume_pending_claude_uri(*, data_root: str = config.DATA_ROOT, ttl_sec: float = PENDING_URI_TTL_SEC) -> dict | None:
    """Read, securely zero-overwrite, and delete staged `pending-uri.enc` into RAM (rejects expired payloads)."""
    p = pending_uri_file_path(data_root)
    if not os.path.isfile(p):
        return None
    enc = ""
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            enc = f.read().strip()
    finally:
        try:
            sz = os.path.getsize(p) if os.path.isfile(p) else 0
            with open(p, "wb") as wf:
                wf.write(b"\x00" * max(sz, 128))
                wf.flush()
            os.remove(p)
        except OSError:
            pass
    if not enc:
        return None
    try:
        raw = secret_store.decrypt_secret(enc)
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        clean_uri = validate_claude_uri(str(data.get("uri") or ""))
        created = float(data.get("created_at") or 0.0)
        age = time.time() - created
        if age < -30.0 or age > float(ttl_sec):
            return None
        data["uri"] = clean_uri
        data["uri_preview"] = str(data.get("uri_preview") or mask_claude_uri(clean_uri))
        return data
    except Exception:
        return None


def _restore_claude_uri_if_needed(original_val: str | None, slot_root: str, slot_id: str, slots_dir: str) -> None:
    if not platform_util.IS_WINDOWS:
        return
    cur = read_claude_uri_reg() or ""
    if not cur:
        return
    if os.path.normcase(os.path.abspath(slot_root)) in os.path.normcase(cur):
        try:
            if original_val is not None:
                import winreg
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CLAUDE_URI_REG_PATH) as k:
                    winreg.SetValueEx(k, "", 0, winreg.REG_SZ, original_val)
                slot_guard.append_slot_log(slot_id, "[ProtocolGuard] 已恢复 claude:// 协议指向防槽位抢占", "INFO", slots_dir)
            else:
                # Fresh Windows machine had no claude:// key before Electron registered its bare unshielded .exe -> bind safely to SBClaude!
                bind_claude_uri_to_default_slot()
                slot_guard.append_slot_log(slot_id, "[ProtocolGuard] 检测到新机 claude:// 被槽位裸路径抢占，已自动改绑为 SBClaude 安全入口", "INFO", slots_dir)
        except OSError:
            pass


def _read_live_state_watchdog_pid(slot_id: str, slots_dir: str) -> int:
    """Return live watchdog PID from watchdog_state.json (covers `--launch-default` launches without `--slot` in argv)."""
    st_path = config.slot_paths(slot_id, slots_dir)["watchdog_state_path"]
    if not os.path.isfile(st_path):
        return 0
    try:
        with open(st_path, "r", encoding="utf-8") as f:
            st = json.load(f)
        if not isinstance(st, dict) or st.get("slot_id") != slot_id:
            return 0
        wpid = int(st.get("watchdog_pid") or 0)
        return wpid if (wpid > 0 and _is_pid_alive(wpid)) else 0
    except Exception:
        return 0


def _acquire_slot_lock(lock_path: str):
    """Acquire a non-blocking cross-process OS file lock (Windows msvcrt / POSIX fcntl).

    Returns the open lock file handle on success, or None if another watchdog holds the lock.
    """
    os.makedirs(os.path.dirname(os.path.abspath(lock_path)), exist_ok=True)
    fp = open(lock_path, "a+b")
    try:
        fp.seek(0, os.SEEK_END)
        if fp.tell() == 0:
            fp.write(b" ")
            fp.flush()
        fp.seek(0)
        if platform_util.IS_WINDOWS:
            import msvcrt
            msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fp
    except OSError:
        try:
            fp.close()
        except OSError:
            pass
        return None


def _release_slot_lock(fp) -> None:
    if fp is None:
        return
    try:
        if platform_util.IS_WINDOWS:
            import msvcrt
            fp.seek(0)
            msvcrt.locking(fp.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fp.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        fp.close()
    except OSError:
        pass


def _cmd_matches_slot_flag(cmd: str, slot_id: str) -> bool:
    """Exact token match for `--slot <slot_id>` (prevents `slot-1` matching `slot-10`)."""
    return bool(re.search(rf"--slot\s+\"?{re.escape(slot_id)}\"?(?:\s|$)", str(cmd or "")))


def _expand_process_tree(roots: list[int], children_map: dict[int, list[int]], skip_pids: set[int]) -> list[int]:
    """BFS-expand all descendant PIDs from root processes (covers MCP servers, Code shell tools, Chromium NetworkService)."""
    out: list[int] = []
    seen: set[int] = set()
    queue = list(roots)
    while queue:
        pid = queue.pop(0)
        if pid in seen or pid in skip_pids:
            continue
        seen.add(pid)
        out.append(pid)
        for child in children_map.get(pid, ()):
            if child not in seen and child not in skip_pids:
                queue.append(child)
    return out


_PROC_CACHE_LOCK = threading.Lock()
_PROC_CACHE_TS = 0.0
_PROC_CACHE_ROWS: list[tuple[int, int, str, str]] = []
_PROC_CACHE_TTL = 1.5


def _invalidate_proc_cache() -> None:
    global _PROC_CACHE_TS, _PROC_CACHE_ROWS
    with _PROC_CACHE_LOCK:
        _PROC_CACHE_TS = 0.0
        _PROC_CACHE_ROWS = []


def _get_os_proc_rows(*, force_refresh: bool = False) -> list[tuple[int, int, str, str]]:
    """Fetch OS process table once and share across sibling slot inspections within a 1.5s TTL."""
    global _PROC_CACHE_TS, _PROC_CACHE_ROWS
    now = time.monotonic()
    if not force_refresh:
        with _PROC_CACHE_LOCK:
            if _PROC_CACHE_ROWS and (now - _PROC_CACHE_TS) < _PROC_CACHE_TTL:
                return list(_PROC_CACHE_ROWS)
    rows: list[tuple[int, int, str, str]] = []
    if platform_util.IS_WINDOWS:
        ps = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$OutputEncoding = [System.Text.Encoding]::UTF8; "
            "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { "
            "$n = [string]$_.Name -replace '[\\r\\n\\t]', ' '; "
            "$c = [string]$_.CommandLine -replace '[\\r\\n\\t]', ' '; "
            "Write-Output ($_.ProcessId.ToString() + \"`t\" + $_.ParentProcessId.ToString() + \"`t\" + $n + \"`t\" + $c) }"
        )
        try:
            res = platform_util.run_quiet(["powershell.exe", "-NoProfile", "-Command", ps], timeout=8)
            for ln in res.stdout.splitlines():
                parts = ln.split("\t", 3)
                if len(parts) < 4 or not parts[0].isdigit() or not parts[1].isdigit():
                    continue
                rows.append((int(parts[0]), int(parts[1]), parts[2].strip(), parts[3]))
        except Exception:
            return []
    else:
        try:
            res = platform_util.run_quiet(["ps", "-axo", "pid=,ppid=,command="], timeout=5)
            for ln in res.stdout.splitlines():
                parts = ln.strip().split(None, 2)
                if len(parts) < 3 or not parts[0].isdigit() or not parts[1].isdigit():
                    continue
                cmd = parts[2]
                pname = os.path.basename(cmd.split(None, 1)[0])
                rows.append((int(parts[0]), int(parts[1]), pname, cmd))
        except Exception:
            return []
    with _PROC_CACHE_LOCK:
        _PROC_CACHE_TS = time.monotonic()
        _PROC_CACHE_ROWS = rows
    return list(rows)


def _list_slot_pids(slot_id: str, slots_dir: str = config.SLOTS_DIR, *, force_refresh: bool = False) -> dict:
    paths = config.slot_paths(slot_id, slots_dir)
    out: dict = {"app": [], "cli": [], "browser": [], "fp_guardian": [], "watchdog": [], "pid_names": {}}
    proc_rows = _get_os_proc_rows(force_refresh=force_refresh)
    if not proc_rows:
        return out

    children_map: dict[int, list[int]] = {}
    pid_names: dict[int, str] = {}
    for pid, ppid, pname, _cmd in proc_rows:
        children_map.setdefault(ppid, []).append(pid)
        pid_names[pid] = pname

    app_roots: list[int] = []
    cli_roots: list[int] = []
    browser_roots: list[int] = []
    fp_roots: list[int] = []
    wd_roots: list[int] = []
    infra_pids: set[int] = set()

    exe_name_l = paths["exe_name"].lower()
    cli_name_l = paths["cli_exe_name"].lower()
    desk_dir_l = paths["desktop_dir"].lower()
    udata_dir_l = paths["user_data_dir"].lower()
    bdir_l = paths["browser_data_dir"].lower()
    cli_path_l = paths["cli_exe_path"].lower()
    mihomo_name_l = slot_mihomo.MIHOMO_BIN_NAME.lower()

    for pid, _ppid, pname, cmd in proc_rows:
        pname_l = pname.lower()
        cmd_l = cmd.lower()
        if pname_l == mihomo_name_l or "cg-mihomo" in pname_l:
            infra_pids.add(pid)
            continue
        is_fp = ("slot_browser_fp.py" in cmd_l or "--internal-slot_browser_fp" in cmd_l) and _cmd_matches_slot_flag(cmd, slot_id)
        if is_fp:
            fp_roots.append(pid)
            infra_pids.add(pid)
            continue
        is_wd = (
            ("slot_watchdog.py" in cmd_l or "--internal-slot_watchdog" in cmd_l)
            and _cmd_matches_slot_flag(cmd, slot_id)
            and "--launch-cli" not in cmd_l
        )
        if is_wd:
            wd_roots.append(pid)
            infra_pids.add(pid)
            continue
        if "panel_server.py" in cmd_l or "--internal-panel_server" in cmd_l:
            infra_pids.add(pid)
            continue

        if platform_util.IS_WINDOWS:
            if pname_l == exe_name_l or ((desk_dir_l in cmd_l or udata_dir_l in cmd_l) and pname_l not in ("powershell.exe", "pwsh.exe", "cmd.exe", "explorer.exe")):
                app_roots.append(pid)
            elif pname_l == cli_name_l or (cli_path_l in cmd_l and pname_l not in ("powershell.exe", "pwsh.exe", "cmd.exe")):
                cli_roots.append(pid)
            elif pname_l in ("chrome.exe", "msedge.exe", "brave.exe") and bdir_l in cmd_l:
                browser_roots.append(pid)
        else:
            if paths["desktop_dir"] in cmd or (paths["user_data_dir"] in cmd and "Claude" in cmd):
                app_roots.append(pid)
            elif paths["cli_exe_path"] in cmd:
                cli_roots.append(pid)
            elif paths["browser_data_dir"] in cmd:
                browser_roots.append(pid)

    state_wpid = _read_live_state_watchdog_pid(slot_id, slots_dir)
    if state_wpid:
        infra_pids.add(state_wpid)
        if state_wpid not in wd_roots:
            wd_roots.append(state_wpid)

    cli_tree = _expand_process_tree(cli_roots, children_map, infra_pids)
    browser_tree = _expand_process_tree(browser_roots, children_map, infra_pids | set(cli_tree))
    app_tree = _expand_process_tree(app_roots, children_map, infra_pids | set(cli_tree) | set(browser_tree))

    out["app"] = app_tree
    out["cli"] = cli_tree
    out["browser"] = browser_tree
    out["fp_guardian"] = fp_roots
    out["watchdog"] = wd_roots
    out["pid_names"] = {p: pid_names.get(p, "") for p in (app_tree + cli_tree + browser_tree + fp_roots + wd_roots)}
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
        "pid_names": pids.get("pid_names", {}),
    }


def focus_slot_window(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> bool:
    if platform_util.IS_MACOS:
        pids = _list_slot_pids(slot_id, slots_dir)["app"]
        if not pids:
            return False
        # Prefer the main Claude.app process (exclude Renderer/GPU Helper PIDs)
        target_pid = pids[0]
        try:
            ps_r = platform_util.run_quiet(["ps", "-axo", "pid=,command="], timeout=4)
            pid_set = set(pids)
            for ln in ps_r.stdout.splitlines():
                parts = ln.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit() and int(parts[0]) in pid_set and "Helper" not in parts[1]:
                    target_pid = int(parts[0])
                    break
        except Exception:
            pass
        res = platform_util.run_quiet(
            ["osascript", "-e", f'tell application "System Events" to set frontmost of first process whose unix id is {int(target_pid)} to true'],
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


def stop_slot_browser_processes(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> int:
    """Terminate ONLY this slot's isolated fingerprint browser & CDP guardian (never touches user's daily browser)."""
    pids = _list_slot_pids(slot_id, slots_dir, force_refresh=True)
    killed = 0
    for pid in pids.get("fp_guardian", []) + pids.get("browser", []):
        if pid != os.getpid() and platform_util.kill_pid_tree(pid):
            killed += 1
    _invalidate_proc_cache()
    return killed


def _wipe_slot_mihomo_runtime_config(paths: dict[str, str]) -> None:
    cfg = os.path.join(paths["mihomo_dir"], "runtime-config.yaml")
    if os.path.isfile(cfg):
        try:
            sz = os.path.getsize(cfg)
            with open(cfg, "wb") as f:
                f.write(b"\x00" * max(sz, 128))
                f.flush()
            os.remove(cfg)
        except OSError:
            pass


def _clear_watchdog_state_fields(paths: dict[str, str]) -> None:
    st_p = paths["watchdog_state_path"]
    if not os.path.isfile(st_p):
        return
    try:
        with open(st_p, "r", encoding="utf-8") as f:
            st = json.load(f)
        if isinstance(st, dict):
            st["watchdog_pid"] = 0
            st["desktop_pid"] = None
            st["mihomo_pid"] = None
            st["mihomo_ctrl_port"] = 0
            st["mihomo_ctrl_secret"] = ""
            st["guard_only"] = False
            with open(st_p, "w", encoding="utf-8") as f:
                json.dump(st, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def stop_slot_processes(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> dict:
    pids = _list_slot_pids(slot_id, slots_dir, force_refresh=True)
    killed = 0
    for pid in pids["app"] + pids["cli"] + pids["browser"] + pids.get("fp_guardian", []):
        if pid != os.getpid() and platform_util.kill_pid_tree(pid):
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
    _wipe_slot_mihomo_runtime_config(paths)
    _clear_watchdog_state_fields(paths)
    _invalidate_proc_cache()
    slot_guard.append_slot_log(slot_id, f"[Stop] 已停止本槽位进程 (terminated={killed})", "INFO", slots_dir)
    return {"ok": True, "terminated": killed}


def build_slot_process_env(slot: dict, slots_dir: str = config.SLOTS_DIR) -> dict[str, str]:
    paths = slot_guard.ensure_slot_sandbox_env_files(slot["id"], slots_dir)
    env = os.environ.copy()
    poison_upper = {k.upper() for k in slot_guard.POISONING_HOST_ENV_KEYS}
    for existing_k in list(env.keys()):
        if (existing_k.upper() in poison_upper) if platform_util.IS_WINDOWS else (existing_k in slot_guard.POISONING_HOST_ENV_KEYS):
            env.pop(existing_k, None)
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
        "--proxy-bypass-list=127.0.0.1",
        # Do NOT pass --host-resolver-rules to Claude Desktop: v19.28495.1+ app.asar switch blacklist (Vde) refuses to start (Exit=1)
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        "--disable-quic",
        "--disable-features=AsyncDns,DnsOverHttps,MediaRouter,DialMediaRouteProvider,WebRtcHideLocalIpsWithMdns",
        "--disable-background-networking",
        f"--lang={lang}",
        f"--accept-lang={lang},en",
    ]
    if extra_args:
        args.extend(extra_args)
    return args


def deliver_claude_uri(slot: dict, uri: str, slots_dir: str = config.SLOTS_DIR) -> dict:
    clean_uri = validate_claude_uri(uri)
    _invalidate_proc_cache()
    if not is_slot_running(slot["id"], slots_dir)["running"]:
        raise RuntimeError("请先启动该槽位桌面端，再投递登录链接")
    paths = config.slot_paths(slot["id"], slots_dir)
    orig_reg = read_claude_uri_reg()
    env = build_slot_process_env(slot, slots_dir=slots_dir)
    if platform_util.IS_MACOS:
        _invalidate_proc_cache()
        if not is_slot_running(slot["id"], slots_dir)["running"]:
            raise RuntimeError("该槽位桌面端已退出，拒绝冷启动裸连投递")
        app_bundle = os.path.join(paths["desktop_dir"], "Claude.app")
        subprocess.Popen(["open", "-g", "-a", app_bundle, clean_uri], cwd=paths["desktop_dir"], env=env)
    else:
        args = build_desktop_args(slot, slots_dir=slots_dir, extra_args=[clean_uri])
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
            kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetModuleHandleW.restype = ctypes.c_void_p
            user32.RegisterClassW.argtypes = [ctypes.c_void_p]
            user32.RegisterClassW.restype = wintypes.ATOM
            user32.CreateWindowExW.argtypes = [
                wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                wintypes.HWND, wintypes.HMENU, ctypes.c_void_p, ctypes.c_void_p,
            ]
            user32.CreateWindowExW.restype = wintypes.HWND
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


def focus_panel_window() -> bool:
    """Bring an already-open SBClaude native workbench window to foreground without opening duplicate browser tabs."""
    if platform_util.IS_WINDOWS:
        try:
            from ctypes import wintypes
            user32 = ctypes.windll.user32
            WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
            found: list[int] = []

            def _cb(hwnd, _lp):
                if not user32.IsWindowVisible(hwnd):
                    return True
                ln = user32.GetWindowTextLengthW(hwnd)
                if ln <= 0 or ln > 256:
                    return True
                buf = ctypes.create_unicode_buffer(ln + 1)
                user32.GetWindowTextW(hwnd, buf, ln + 1)
                if "SBClaude" in buf.value and "工作台" in buf.value:
                    found.append(hwnd)
                    return False
                return True

            user32.EnumWindows(WNDENUMPROC(_cb), 0)
            if found:
                hwnd = found[0]
                if user32.IsIconic(hwnd):
                    user32.ShowWindow(hwnd, 9)
                user32.SetForegroundWindow(hwnd)
                return True
        except Exception:
            return False
        return False
    if platform_util.IS_MACOS:
        try:
            res = platform_util.run_quiet(
                ["osascript", "-e", 'tell application "System Events" to set frontmost of first process whose name is "SBClaude" to true'],
                timeout=2.5,
            )
            return res.returncode == 0
        except Exception:
            return False
    return False


def focus_or_open_panel() -> None:
    """Focus an existing SBClaude native window, or launch/open the workbench cleanly."""
    url = f"http://{config.PANEL_HOST}:{config.PANEL_PORT}/"
    try:
        if slot_guard.is_local_port_open(config.PANEL_PORT, timeout=0.4):
            if focus_panel_window():
                return
            platform_util.open_app_window(url)
            return
        if config.IS_FROZEN:
            kwargs: dict = {"cwd": config.DATA_ROOT}
            if platform_util.IS_WINDOWS:
                kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            subprocess.Popen([sys.executable], **kwargs)
        else:
            subprocess.Popen(platform_util.build_internal_cmd("panel_server"), cwd=config.REPO_ROOT)
    except Exception:
        pass


def _notify_user_and_open_panel(title: str, message: str) -> None:
    """Visible alert + auto-open protection dashboard when a silent desktop shortcut is blocked."""
    focus_or_open_panel()
    try:
        if platform_util.IS_WINDOWS:
            ctypes.windll.user32.MessageBoxW(None, message, title, 0x50030)
        elif platform_util.IS_MACOS:
            platform_util.run_quiet(
                [
                    "osascript",
                    "-e", "on run argv",
                    "-e", "activate",
                    "-e", 'display dialog (item 1 of argv) buttons {"好"} default button 1 with icon caution with title (item 2 of argv)',
                    "-e", "end run",
                    "--", message, title,
                ],
                timeout=12,
            )
    except Exception:
        pass


def seed_isolated_browser_prefs(slot: dict, slots_dir: str = config.SLOTS_DIR, fp: dict | None = None) -> str:
    """Pre-seed isolated Chromium/Edge Default/Preferences (WebRTC lock, DNS prefetch off, profile label, locale)."""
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
    langs = (fp or {}).get("languages")
    if isinstance(langs, list) and langs:
        accept_langs = ",".join(str(x) for x in langs)
    else:
        lang = str((fp or {}).get("locale") or slot.get("lang") or "en-US")
        accept_langs = f"{lang},en"
    prefs.setdefault("intl", {})["accept_languages"] = accept_langs
    webrtc = prefs.setdefault("webrtc", {})
    webrtc["ip_handling_policy"] = "disable_non_proxied_udp"
    webrtc["multiple_routes_enabled"] = False
    webrtc["nonproxied_udp_enabled"] = False
    prefs.setdefault("dns_prefetching", {})["enabled"] = False
    prefs.setdefault("translate", {})["enabled"] = False
    prof = prefs.setdefault("profile", {})
    prof["name"] = f"SBClaude · {slot.get('name') or slot['id']} ({slot.get('expected_exit_ip', '')})"
    cvals = prof.setdefault("default_content_setting_values", {})
    cvals["geolocation"] = 2
    cvals["notifications"] = 2
    with open(pref_path, "w", encoding="utf-8") as f:
        json.dump(prefs, f, ensure_ascii=False, indent=2)
    return pref_path


def build_isolated_browser_args(
    slot: dict,
    browser_exe: str,
    url: str = slot_browser_fp.DEFAULT_CHECK_URL,
    *,
    slots_dir: str = config.SLOTS_DIR,
    fp: dict | None = None,
    cdp_port: int = 0,
) -> list[str]:
    """Build hardened Chromium/Edge CLI args for per-slot OS-adaptive fingerprint isolation.

    Defaults to opening `https://ip.net.coffee` (NEVER auto-opens `https://claude.ai`).
    When `cdp_port > 0`, opens `about:blank` first so the stealth CDP guardian attaches and
    applies `Emulation.*` + `Page.addScriptToEvaluateOnNewDocument` before navigating to `url`.
    """
    paths = config.slot_paths(slot["id"], slots_dir)
    port = int(slot["local_port"])
    lang = str((fp or {}).get("locale") or slot.get("lang") or "en-US")
    langs = (fp or {}).get("languages")
    accept_lang = ",".join(str(x) for x in langs) if isinstance(langs, list) and langs else f"{lang},en"
    win_w = int((fp or {}).get("window_width") or 1340)
    win_h = int((fp or {}).get("window_height") or 860)
    clean_url = str(url or slot_browser_fp.DEFAULT_CHECK_URL).strip() or slot_browser_fp.DEFAULT_CHECK_URL
    if not clean_url.lower().startswith(("https://", "http://")):
        raise ValueError("仅允许在指纹浏览器中打开 http:// 或 https:// 链接")
    args = [
        browser_exe,
        f"--user-data-dir={paths['browser_data_dir']}",
        f"--proxy-server=http://127.0.0.1:{port}",
        "--proxy-bypass-list=127.0.0.1;localhost",
        "--host-resolver-rules=MAP localhost 127.0.0.1 , MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--enforce-webrtc-ip-permission-check",
        "--disable-quic",
        "--disable-features=AsyncDns,DnsOverHttps,MediaRouter,DialMediaRouteProvider,WebRtcHideLocalIpsWithMdns",
        "--disable-component-extensions-with-background-pages",
        "--disable-blink-features=AutomationControlled",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        f"--window-size={win_w},{win_h}",
        f"--lang={lang}",
        f"--accept-lang={accept_lang}",
    ]
    if cdp_port > 0:
        args.extend([
            f"--remote-debugging-port={int(cdp_port)}",
            "--remote-debugging-address=127.0.0.1",
            "about:blank",
        ])
    else:
        args.append(clean_url)
    return args


def launch_slot_isolated_browser(
    slot: dict,
    url: str = slot_browser_fp.DEFAULT_CHECK_URL,
    *,
    slots_json: str = config.SLOTS_JSON,
    slots_dir: str = config.SLOTS_DIR,
    browser_pref: str | None = None,
) -> dict:
    """Fail-Closed launcher for a slot's OS-adaptive built-in fingerprint browser (opens ip.net.coffee by default)."""
    sid = slot["id"]
    port = int(slot["local_port"])
    paths = config.slot_paths(sid, slots_dir)
    clean_url = str(url or slot_browser_fp.DEFAULT_CHECK_URL).strip() or slot_browser_fp.DEFAULT_CHECK_URL

    lk = slot_guard.get_lock_state(sid, slots_dir)
    if lk["locked"]:
        raise RuntimeError(f"槽位已拉闸锁定：{lk['reason']}，请先复检解锁")

    port_open = slot_guard.is_local_port_open(port, timeout=0.5)
    if not port_open and slot.get("mode") == "external":
        raise RuntimeError(f"外部代理端口 127.0.0.1:{port} 未监听")
    if (not port_open) or (not is_slot_running(sid, slots_dir)["watchdog_alive"]):
        kwargs: dict = {"cwd": config.REPO_ROOT}
        if platform_util.IS_WINDOWS:
            kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        wd_proc = subprocess.Popen(
            platform_util.build_internal_cmd("slot_watchdog", ["--slot", sid, "--guard-only", "--browser-guard", "--slots-json", slots_json, "--slots-dir", slots_dir]),
            **kwargs,
        )
        deadline = time.monotonic() + 14.0
        while time.monotonic() < deadline:
            if wd_proc.poll() is not None:
                raise RuntimeError("指纹浏览器独立代理门禁未通过或异常退出，请查看日志")
            if slot_guard.is_local_port_open(port, timeout=0.4) and _read_live_state_watchdog_pid(sid, slots_dir) > 0:
                break
            time.sleep(0.25)
        if not slot_guard.is_local_port_open(port, timeout=0.5):
            raise RuntimeError(f"独立代理端口 127.0.0.1:{port} 启动超时")

    probe = slot_guard.probe_exit_ip_via_local_port(port, timeout=10.0)
    if not probe.get("ok") or probe.get("ip") != slot["expected_exit_ip"]:
        raise RuntimeError(f"打开指纹浏览器前出口校验失败: {probe.get('error') or probe.get('ip')}")

    geo = slot_guard.fetch_exit_ip_geo(port, probe["ip"])
    if not geo.get("ok"):
        geo = slot_guard.get_cached_geo(probe["ip"]) or geo

    fp = slot_browser_fp.ensure_slot_fingerprint(slot, slots_dir=slots_dir, geo=geo, browser_pref=browser_pref)
    browser_exe = platform_util.find_chromium_browser_exe(fp.get("browser_pref", "auto"))
    if not browser_exe:
        raise RuntimeError("未检测到本机 Chrome / Edge / Brave 浏览器，请先安装或使用 AdsPower")

    # Always bypass the 1.5s process cache here so a rapid reset+relaunch NEVER mistakes a just-killed browser for live!
    cdp_port = slot_browser_fp.find_free_loopback_port()
    already_running = bool(_list_slot_pids(sid, slots_dir, force_refresh=True).get("browser"))
    use_cdp = not already_running

    if use_cdp:
        try:
            os.makedirs(os.path.dirname(paths["browser_cdp_path"]), exist_ok=True)
            with open(paths["browser_cdp_path"], "w", encoding="utf-8") as cf:
                json.dump({"cdp_port": int(cdp_port), "ts": time.time()}, cf)
        except OSError:
            pass
    seed_isolated_browser_prefs(slot, slots_dir=slots_dir, fp=fp)
    args = build_isolated_browser_args(
        slot,
        browser_exe,
        url=clean_url,
        slots_dir=slots_dir,
        fp=fp,
        cdp_port=cdp_port if use_cdp else 0,
    )
    env = build_slot_process_env(slot, slots_dir=slots_dir)
    kwargs = {"env": env}
    if platform_util.IS_WINDOWS:
        kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0)
    br_proc = subprocess.Popen(args, **kwargs)
    _invalidate_proc_cache()

    cdp_attached = False
    if use_cdp:
        os.makedirs(paths["temp_dir"], exist_ok=True)
        ready_file = os.path.join(paths["temp_dir"], f"fp-ready-{os.getpid()}-{cdp_port}.json")
        try:
            if os.path.exists(ready_file):
                os.remove(ready_file)
        except OSError:
            pass
        g_kwargs: dict = {"cwd": config.REPO_ROOT}
        if platform_util.IS_WINDOWS:
            g_kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        subprocess.Popen(
            platform_util.build_internal_cmd(
                "slot_browser_fp",
                [
                    "--slot", sid,
                    "--cdp-port", str(cdp_port),
                    "--slots-dir", slots_dir,
                    "--browser-pid", str(br_proc.pid),
                    "--url", clean_url,
                    "--ready-file", ready_file,
                ],
            ),
            **g_kwargs,
        )
        wait_until = time.monotonic() + 4.5
        while time.monotonic() < wait_until:
            if os.path.isfile(ready_file):
                cdp_attached = True
                try:
                    os.remove(ready_file)
                except OSError:
                    pass
                break
            time.sleep(0.15)
        if not cdp_attached:
            # Fail-Closed: never leave an uncloaked browser running with real host timezone/WebRTC!
            try:
                platform_util.kill_pid_tree(br_proc.pid)
            except Exception:
                pass
            stop_slot_browser_processes(sid, slots_dir)
            try:
                if os.path.isfile(paths["browser_cdp_path"]):
                    os.remove(paths["browser_cdp_path"])
            except OSError:
                pass
            slot_guard.append_slot_log(sid, "[BrowserFP] CDP 隐匿注入超时，已按 Fail-Closed 关闭未伪装浏览器", "ERROR", slots_dir)
            raise RuntimeError("指纹浏览器安全 CDP 注入超时（未完成时区/WebRTC 伪装），已按 Fail-Closed 自动关闭防泄露；请关闭残留窗口后重试")

    slot_guard.append_slot_log(
        sid,
        f"[BrowserFP] 已启动 {fp['os_label']} 自适应指纹浏览器 ({os.path.basename(browser_exe)}, exit={probe['ip']}, tz={fp['timezone']}, cdp={'OK' if cdp_attached else 'REUSE'}, url={clean_url})",
        "OK",
        slots_dir,
    )
    return {
        "ok": True,
        "browser": os.path.basename(browser_exe),
        "exit_ip": probe["ip"],
        "proxy": f"http://127.0.0.1:{port}",
        "check_url": clean_url,
        "cdp_attached": cdp_attached,
        "fingerprint": fp,
        "message": f"已通过独立出口 {probe['ip']} 启动 {fp['os_label']} 自适应指纹浏览器并打开 {clean_url}（已自动对齐时区 {fp['timezone']}）✅",
    }


def reset_slot_fingerprint_browser(
    slot: dict,
    *,
    slots_dir: str = config.SLOTS_DIR,
    slots_json: str = config.SLOTS_JSON,
    geo: dict | None = None,
    relaunch: bool = False,
) -> dict:
    """One-click recovery for failed registrations: close ONLY this slot's browser, wipe browser-data, roll a fresh OS-adaptive fingerprint."""
    sid = config.validate_slot_id(slot["id"])
    paths = config.slot_paths(sid, slots_dir)
    bdir = os.path.abspath(paths["browser_data_dir"])
    slot_root = os.path.abspath(paths["root"])
    if os.path.normcase(os.path.dirname(bdir)) != os.path.normcase(slot_root) or os.path.basename(bdir) != "browser-data":
        raise RuntimeError("浏览器数据目录路径校验失败，拒绝清理")

    killed = stop_slot_browser_processes(sid, slots_dir)
    if killed:
        time.sleep(0.55)

    removed_entries = 0
    if os.path.isdir(bdir):
        last_err: Exception | None = None
        for attempt in range(5):
            try:
                for entry in list(os.listdir(bdir)):
                    full = os.path.join(bdir, entry)
                    if os.path.isdir(full) and not os.path.islink(full):
                        shutil.rmtree(full)
                    else:
                        os.unlink(full)
                    removed_entries += 1
                last_err = None
                break
            except OSError as exc:
                last_err = exc
                time.sleep(0.35)
        if last_err is not None:
            raise RuntimeError(f"仍有进程占用该槽位浏览器文件，请手动关闭其窗口后重试：{last_err}")
    os.makedirs(bdir, exist_ok=True)

    cached_geo = geo or slot_guard.get_cached_geo(slot.get("expected_exit_ip", ""))
    new_fp = slot_browser_fp.ensure_slot_fingerprint(slot, slots_dir=slots_dir, geo=cached_geo, force_new=True)
    slot_guard.append_slot_log(
        sid,
        f"[BrowserFP] 一键清空指纹浏览器并换新指纹完成 (closed={killed}, cleared={removed_entries}, seed={new_fp['seed_hex']}, gpu={new_fp['webgl_renderer'][:36]})",
        "OK",
        slots_dir,
    )

    result: dict = {
        "ok": True,
        "slot_id": sid,
        "closed_processes": killed,
        "cleared_entries": removed_entries,
        "fingerprint": new_fp,
        "relaunched": False,
        "message": f"已清空本槽位浏览器 Cookie/缓存并换新 {new_fp['os_label']} 指纹（种子 {new_fp['seed_hex']}）✅",
    }
    if relaunch:
        launch_res = launch_slot_isolated_browser(
            slot,
            url=slot_browser_fp.DEFAULT_CHECK_URL,
            slots_json=slots_json,
            slots_dir=slots_dir,
        )
        result["relaunched"] = True
        result["launch"] = launch_res
        result["fingerprint"] = launch_res.get("fingerprint") or new_fp
        result["message"] = f"已清空旧数据、换新指纹（{new_fp['seed_hex']}）并重新打开 {slot_browser_fp.DEFAULT_CHECK_URL} ✅"
    return result


def swap_unlogged_slot_ip_and_retry(
    store: config.SlotStore,
    slot_id: str,
    *,
    mode: str,
    expected_exit_ip: str,
    upstream_raw: str = "",
    tz: str = "",
    lang: str = "",
    expire_at: str = "",
    route_style: str = "",
    slots_dir: str = config.SLOTS_DIR,
    slots_json: str = config.SLOTS_JSON,
    relaunch: bool = False,
) -> dict:
    """Allow swapping to a fresh residential IP + wiping browser-data ONLY when the slot has NEVER logged in."""
    sid = config.validate_slot_id(slot_id)
    existing = store.get(sid)
    if not existing:
        raise ValueError(f"未找到槽位: {sid}")
    stop_slot_processes(sid, slots_dir)
    if slot_guard.detect_slot_logged_in(sid, slots_dir, fail_closed_on_lock=True).get("logged_in"):
        raise RuntimeError("该槽位已存在登录态（或登录态文件被占用），为防止串号禁止换绑 IP；请新建独立槽位")

    old_ip = existing["expected_exit_ip"]
    updated = store.replace_slot_route(
        sid,
        mode=mode,
        expected_exit_ip=expected_exit_ip,
        upstream_raw=upstream_raw,
        tz=tz,
        lang=lang,
        expire_at=expire_at,
        route_style=route_style,
    )
    slot_guard.heal_slot_settings_env(updated, slots_dir=slots_dir)
    slot_guard.set_lock_state(sid, False, f"未登录槽位换新 IP 重试 ({old_ip} -> {updated['expected_exit_ip']})", slots_dir=slots_dir)
    slot_guard.append_slot_log(
        sid,
        f"[SwapIP] 未登录槽位换绑新出口 IP: {old_ip} -> {updated['expected_exit_ip']}",
        "OK",
        slots_dir,
    )
    rst = reset_slot_fingerprint_browser(
        updated,
        slots_dir=slots_dir,
        slots_json=slots_json,
        geo=slot_guard.get_cached_geo(updated["expected_exit_ip"]),
        relaunch=relaunch,
    )
    safe_slot = {k: v for k, v in updated.items() if k != "upstream_enc"}
    return {
        "ok": True,
        "slot": safe_slot,
        "old_ip": old_ip,
        "new_ip": updated["expected_exit_ip"],
        **{k: v for k, v in rst.items() if k != "ok"},
        "message": f"已为未登录槽位换绑新 IP ({updated['expected_exit_ip']})、清空浏览器数据并换新指纹" + (f"，并重新打开 {slot_browser_fp.DEFAULT_CHECK_URL}" if relaunch else "") + " ✅",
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

    port_open = slot_guard.is_local_port_open(port, timeout=0.5)
    if not port_open and slot.get("mode") == "external":
        raise RuntimeError(f"外部代理端口 127.0.0.1:{port} 未监听")
    if (not port_open) or (not is_slot_running(sid, slots_dir)["watchdog_alive"]):
        kwargs = {}
        if platform_util.IS_WINDOWS:
            kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        wd_proc = subprocess.Popen(
            platform_util.build_internal_cmd("slot_watchdog", ["--slot", sid, "--guard-only", "--slots-json", slots_json, "--slots-dir", slots_dir]),
            cwd=config.REPO_ROOT,
            **kwargs,
        )
        deadline = time.monotonic() + 14.0
        while time.monotonic() < deadline:
            if wd_proc.poll() is not None:
                raise RuntimeError("CLI 守护看门狗启动失败或门禁未通过，请查看槽位日志")
            if slot_guard.is_local_port_open(port, timeout=0.4) and _read_live_state_watchdog_pid(sid, slots_dir) > 0:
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
        # Write a UTF-8 helper .cmd instead of passing quoted paths to `cmd.exe /k` list argv (which list2cmdline breaks!)
        os.makedirs(paths["temp_dir"], exist_ok=True)
        helper_cmd = os.path.join(paths["temp_dir"], "open-cli.cmd")
        title = f"SBClaude CLI [{sid}] 127.0.0.1:{port} to {slot['expected_exit_ip']}"
        with open(helper_cmd, "w", encoding="utf-8", newline="") as f:
            f.write(
                f"@echo off\r\nchcp 65001 >nul\r\n"
                f"title {title}\r\n"
                f"echo [SBClaude] Slot={sid} Proxy=127.0.0.1:{port} ExitIP={slot['expected_exit_ip']}\r\n"
                f'"{paths["cli_exe_path"]}"\r\n'
            )
        subprocess.Popen(f'cmd.exe /k ""{helper_cmd}""', cwd=work_dir, env=env, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10))
    else:
        # macOS Terminal.app launch with safely quoted isolated env script (unset host poison vars + prepend slot bin to PATH)
        helper = os.path.join(paths["temp_dir"], "open-cli.command")
        mac_env_map = dict(slot_guard.required_slot_env(slot, slots_dir=slots_dir))
        mac_env_map["TMPDIR"] = paths["temp_dir"]
        mac_env_map["XDG_CONFIG_HOME"] = paths["profile_dir"]
        unsets = " ".join(slot_guard.POISONING_HOST_ENV_KEYS)
        exports = "\n".join(f"export {k}={shlex.quote(str(v))}" for k, v in mac_env_map.items())
        with open(helper, "w", encoding="utf-8", newline="\n") as f:
            f.write(
                f"#!/usr/bin/env bash\nunset {unsets}\n{exports}\n"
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
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
            k32.GetExitCodeProcess.restype = ctypes.c_int
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            handle = k32.OpenProcess(0x1000, 0, int(pid))  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return ctypes.get_last_error() == 5  # ERROR_ACCESS_DENIED => live elevated process
            try:
                code = ctypes.c_uint32(0)
                if k32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return code.value == 259  # STILL_ACTIVE
                return False
            finally:
                k32.CloseHandle(handle)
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


def _read_watchdog_state_dict(paths: dict[str, str]) -> dict:
    try:
        if os.path.isfile(paths["watchdog_state_path"]):
            with open(paths["watchdog_state_path"], "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _classify_existing_watchdog(
    other_wd_pids: list[int],
    wd_state: dict | None,
    *,
    guard_only: bool,
    port_open: bool,
) -> str:
    """Classify concurrent watchdog launch into 'fresh', 'reuse_guard', or 'duplicate'.

    Prevents rapid double-clicks on 'Start Desktop' from misidentifying an in-flight
    desktop watchdog as a guard-only proxy and spawning a duplicate watchdog that later
    triggers a false Fail-Closed lock when the first exits.
    """
    if not other_wd_pids:
        return "fresh"
    st = wd_state if isinstance(wd_state, dict) else {}
    if (not guard_only) and port_open and bool(st.get("guard_only")):
        return "reuse_guard"
    return "duplicate"


def run_slot_watchdog(
    slot_id: str,
    *,
    slots_json: str = config.SLOTS_JSON,
    slots_dir: str = config.SLOTS_DIR,
    guard_only: bool = False,
    browser_guard: bool = False,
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

    lock_path = os.path.join(paths["root"], "guard.lock" if guard_only else "desktop.lock")
    lock_fp = _acquire_slot_lock(lock_path)
    if lock_fp is None:
        slot_guard.append_slot_log(sid, "[Watchdog] 检测到同槽位跨进程互斥锁被占用，忽略重复拉起（不触碰在运代理）", "INFO", slots_dir)
        if not guard_only and is_slot_running(sid, slots_dir)["running"]:
            if uri_arg and uri_arg.lower().startswith("claude://"):
                deliver_claude_uri(slot, uri_arg, slots_dir)
            else:
                focus_slot_window(sid, slots_dir)
        return 0

    try:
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
        reused_guard_proxy = False
        emergency_triggered = False
        existing_wd_state = _read_watchdog_state_dict(paths)

        other_wd_pids = [p for p in _list_slot_pids(sid, slots_dir).get("watchdog", []) if p != os.getpid()]
        port_open_now = slot_guard.is_local_port_open(port, timeout=0.4)
        wd_action = _classify_existing_watchdog(other_wd_pids, existing_wd_state, guard_only=guard_only, port_open=port_open_now)
        if wd_action == "duplicate":
            slot_guard.append_slot_log(sid, "[Watchdog] 检测到同槽位守护进程已在启动/运行中，忽略重复拉起", "INFO", slots_dir)
            if not guard_only and rt_now["running"]:
                if uri_arg and uri_arg.lower().startswith("claude://"):
                    deliver_claude_uri(slot, uri_arg, slots_dir)
                else:
                    focus_slot_window(sid, slots_dir)
            return 0

        if mode in ("mihomo", "bridge") and port_open_now:
            if wd_action == "reuse_guard":
                # Seamless handoff: slot's own guard-only watchdog (from Fingerprint Browser / CLI) already owns this port!
                reused_guard_proxy = True
                slot_guard.append_slot_log(sid, f"[Watchdog] 检测到同槽位浏览器/CLI 守护代理在线，无缝复用 127.0.0.1:{port}", "OK", slots_dir)
            else:
                _cleanup_stale_orphan_mihomo(sid, slots_dir)
                if slot_guard.is_local_port_open(port, timeout=0.4):
                    slot_guard.append_slot_log(sid, f"[Watchdog] 端口 127.0.0.1:{port} 已被占用，拒绝启动", "ERROR", slots_dir)
                    return 2

        if (not reused_guard_proxy) and mode == "mihomo":
            mihomo_runner = slot_mihomo.ManagedMihomoProcess(
                port,
                store.decrypt_upstream(slot),
                paths["mihomo_dir"],
                enable_local_telemetry=True,
            )
            mihomo_runner.start(wait_timeout=8.0)
            slot_guard.append_slot_log(sid, f"[Watchdog] 独立轻量 Mihomo 已上线 127.0.0.1:{port}", "OK", slots_dir)
        elif (not reused_guard_proxy) and mode == "bridge":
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
            prefs_now = config.load_prefs(prefs_path)
            strict_on = bool(prefs_now.get("strict_mode"))
            disable_cowork = slot_guard.is_disable_cowork_enabled(prefs_path)
            gate = slot_guard.run_six_dim_gate(
                slot,
                all_slots,
                slots_dir=slots_dir,
                require_firewall=(not browser_guard),
                require_desktop=(not browser_guard),
                strict_mode=strict_on,
                disable_cowork=disable_cowork,
            )
            if not gate["ok"]:
                failed = [f"{d['title']}:{d['summary']}" for d in gate["dims"] if not d["ok"]]
                slot_guard.append_slot_log(sid, f"[Gate] 门禁拦截 -> {' | '.join(failed)}", "ERROR", slots_dir)
                return 3

            slot_guard.ensure_claude_code_blocker_file(paths["user_data_dir"], disable_cowork=disable_cowork)
            slot_guard.heal_slot_desktop_config(slot, slots_dir=slots_dir, disable_cowork=disable_cowork)
            orig_uri_reg = read_claude_uri_reg()

            def _write_wd_state(desktop_pid: int | None) -> None:
                tmp_st = f"{paths['watchdog_state_path']}.tmp.{os.getpid()}"
                if mihomo_runner and mihomo_runner.proc:
                    mh_pid = mihomo_runner.proc.pid
                    mh_cport = mihomo_runner.ctrl_port
                    mh_csec = mihomo_runner.ctrl_secret
                elif reused_guard_proxy:
                    mh_pid = existing_wd_state.get("mihomo_pid")
                    mh_cport = int(existing_wd_state.get("mihomo_ctrl_port") or 0)
                    mh_csec = str(existing_wd_state.get("mihomo_ctrl_secret") or "")
                else:
                    mh_pid, mh_cport, mh_csec = None, 0, ""
                with open(tmp_st, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "slot_id": sid,
                            "watchdog_pid": os.getpid(),
                            "desktop_pid": desktop_pid,
                            "mihomo_pid": mh_pid,
                            "mihomo_ctrl_port": mh_cport,
                            "mihomo_ctrl_secret": mh_csec,
                            "local_port": port,
                            "mode": mode,
                            "guard_only": guard_only,
                            "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                        },
                        f,
                        ensure_ascii=False,
                        indent=2,
                    )
                if not platform_util.IS_WINDOWS:
                    try:
                        os.chmod(tmp_st, 0o600)
                    except OSError:
                        pass
                os.replace(tmp_st, paths["watchdog_state_path"])

            # Write watchdog_state.json BEFORE launching Desktop so RogueHunter never kills a launching slot
            _write_wd_state(None)
            proc = None
            err_fp = None
            if not guard_only:
                extra = [uri_arg] if (uri_arg and uri_arg.lower().startswith("claude://")) else None
                args = build_desktop_args(slot, slots_dir=slots_dir, extra_args=extra)
                env = build_slot_process_env(slot, slots_dir=slots_dir)
                err_fp = open(paths["stderr_log_path"], "wb")
                proc = subprocess.Popen(args, cwd=paths["desktop_dir"], env=env, stderr=err_fp)
                _invalidate_proc_cache()
                _write_wd_state(proc.pid)
            slot_guard.append_slot_log(sid, f"[Watchdog] 受保护启动完成 (port={port}, exit={slot['expected_exit_ip']})", "OK", slots_dir)

            shutdown_flag = threading.Event()
            holding_desktop_lock = not guard_only

            def _try_handoff_desktop_to_guard_lock() -> None:
                nonlocal lock_fp, holding_desktop_lock
                if not holding_desktop_lock:
                    return
                new_g_fp = _acquire_slot_lock(os.path.join(paths["root"], "guard.lock"))
                if new_g_fp is not None:
                    _release_slot_lock(lock_fp)
                    lock_fp = new_g_fp
                    holding_desktop_lock = False

            def _emergency(reason: str, lock: bool = True) -> None:
                nonlocal emergency_triggered
                if shutdown_flag.is_set():
                    return
                shutdown_flag.set()
                emergency_triggered = True
                if proc is not None:
                    platform_util.kill_pid_tree(proc.pid)
                live_now = _list_slot_pids(sid, slots_dir, force_refresh=True)
                for cpid in live_now["app"] + live_now["cli"] + live_now["browser"] + live_now["fp_guardian"]:
                    if cpid != os.getpid():
                        platform_util.kill_pid_tree(cpid)
                _invalidate_proc_cache()
                if proxy_srv is not None:
                    proxy_srv.shutdown_and_sever()
                if mihomo_runner is not None:
                    mihomo_runner.stop()
                elif reused_guard_proxy:
                    # Emergency Fail-Closed must also sever the reused guard-only watchdog & Mihomo immediately!
                    for wpid in live_now.get("watchdog", []):
                        if wpid != os.getpid():
                            platform_util.kill_pid_tree(wpid)
                    empid = existing_wd_state.get("mihomo_pid")
                    if isinstance(empid, int) and empid > 0:
                        platform_util.kill_pid_tree(empid)
                    _wipe_slot_mihomo_runtime_config(paths)
                if lock:
                    slot_guard.set_lock_state(sid, True, reason, slots_dir=slots_dir)
                slot_guard.append_slot_log(sid, f"[Emergency] {reason} -> 已强杀并切断代理", "ERROR", slots_dir)

            _start_power_watcher(
                lambda: _emergency("系统即将休眠/合盖，已安全关闭本槽位", lock=False),
                lambda: _emergency("休眠唤醒后安全清理残留连接", lock=False),
            )

            port_fail = ip_fail = idle_ticks = tick = 0
            last_route_ip = platform_util.get_local_route_ip()
            try:
                while not shutdown_flag.is_set():
                    tick += 1

                    cur_route = platform_util.get_local_route_ip()
                    if last_route_ip and cur_route and cur_route != last_route_ip:
                        _emergency(f"检测到网络/网卡切换 ({last_route_ip} -> {cur_route})，已安全关闭防泄流", lock=False)
                        break
                    if cur_route:
                        last_route_ip = cur_route

                    if proc is not None and proc.poll() is not None:
                        st_after = _list_slot_pids(sid, slots_dir, force_refresh=True)
                        if not st_after["app"]:
                            if reused_guard_proxy:
                                # Proxy is owned by the sibling guard_only watchdog; exit cleanly so it restores watchdog_state and never races!
                                slot_guard.append_slot_log(sid, f"[Watchdog] 桌面端已退出 (Exit={proc.returncode})，由在运守卫代理继续守护浏览器/CLI", "INFO", slots_dir)
                                break
                            if not st_after["cli"] and not st_after["browser"]:
                                slot_guard.append_slot_log(sid, f"[Watchdog] 桌面端已退出 (Exit={proc.returncode})", "INFO", slots_dir)
                                break
                            # Desktop exited while Browser/CLI remain open: hand off lock from desktop.lock -> guard.lock so Desktop can be restarted!
                            proc = None
                            guard_only = True
                            _write_wd_state(None)
                            _try_handoff_desktop_to_guard_lock()
                        else:
                            proc = None
                            guard_only = True
                            _write_wd_state(None)

                    if guard_only:
                        st_chk = _list_slot_pids(sid, slots_dir)
                        if holding_desktop_lock and not st_chk["app"]:
                            if reused_guard_proxy:
                                slot_guard.append_slot_log(sid, "[Watchdog] 派生桌面进程已全部退出，交还守卫代理继续运行", "INFO", slots_dir)
                                break
                            _try_handoff_desktop_to_guard_lock()
                        if tick > 10:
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

                    # Cross-platform 4.5s real-time full-process-tree active socket leak guard
                    # Covers Desktop + MCP servers + Code shell tools + CLI + Fingerprint Browser on BOTH Windows & macOS
                    if tick % 3 == 0:
                        import slot_audit
                        live = slot_audit.query_slot_live_connections(sid, port, slots_dir)
                        if live.get("running") and (live.get("unsafe_count", 0) > 0 or live.get("udp_count", 0) > 0):
                            bad = [f"{c.get('process') or c.get('role')}:{c.get('remote')}" for c in live.get("connections", []) if not c.get("safe")][:3]
                            _emergency(f"实时抓流检测到非专属端口外连或 UDP ({bad})")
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
                            elif probe.get("drift_detected") or (got_ip and got_ip != slot["expected_exit_ip"]):
                                # Confirmed real exit IP drift or dual-stack split-tunnel leak -> immediate 1st-strike Fail-Closed shutdown!
                                exp_ip = slot["expected_exit_ip"]
                                detail_msg = probe.get("error") or f"{got_ip} != 绑定 {exp_ip}"
                                _emergency(f"实测出口异常/分流泄露 ({detail_msg})")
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
                    before_sleep = time.time()
                    time.sleep(1.5)
                    slept = time.time() - before_sleep
                    if slept > 25.0:
                        _emergency(f"检测到系统休眠/合盖唤醒（时钟跳变 {int(slept)}s），已安全清理防泄流", lock=False)
                        break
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
                if reused_guard_proxy and (not emergency_triggered) and existing_wd_state:
                    tmp_restore = f"{paths['watchdog_state_path']}.restore.{os.getpid()}"
                    with open(tmp_restore, "w", encoding="utf-8") as rf:
                        json.dump(existing_wd_state, rf, ensure_ascii=False, indent=2)
                    if not platform_util.IS_WINDOWS:
                        try:
                            os.chmod(tmp_restore, 0o600)
                        except OSError:
                            pass
                    os.replace(tmp_restore, paths["watchdog_state_path"])
                elif (not reused_guard_proxy) and os.path.isfile(paths["watchdog_state_path"]):
                    _clear_watchdog_state_fields(paths)
            except Exception:
                pass
    finally:
        _release_slot_lock(lock_fp)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SBClaude per-slot watchdog")
    parser.add_argument("--slot", default="")
    parser.add_argument("--launch-default", action="store_true", help="Launch default primary slot (desktop shortcut entry)")
    parser.add_argument("--uri", default="", help="Optional claude:// URI callback argument")
    parser.add_argument("--slots-json", default=config.SLOTS_JSON)
    parser.add_argument("--slots-dir", default=config.SLOTS_DIR)
    parser.add_argument("--guard-only", action="store_true")
    parser.add_argument("--browser-guard", action="store_true")
    parser.add_argument("--launch-cli", action="store_true")
    parser.add_argument("--cwd", default="")
    args, _extra_cli = parser.parse_known_args()

    if args.launch_default:
        # Pin trusted local config paths for URI/shortcut entry so `%1` arguments cannot redirect to untrusted files
        args.slots_json = config.SLOTS_JSON
        args.slots_dir = config.SLOTS_DIR

    store = config.SlotStore(args.slots_json)
    sid = args.slot
    if args.launch_default or not sid:
        all_s = store.list_slots()
        if not all_s:
            # No slots configured yet -> open the control panel cleanly instead of failing silently
            url = f"http://{config.PANEL_HOST}:{config.PANEL_PORT}/"
            if not slot_guard.is_local_port_open(config.PANEL_PORT, timeout=0.4):
                subprocess.Popen(platform_util.build_internal_cmd("panel_server"), cwd=config.REPO_ROOT)
            else:
                platform_util.open_app_window(url)
            return 0
        # Smart Fail-Closed claude:// router (prevents cross-account OAuth linkage on multi-slot setups)
        if args.uri and args.uri.lower().startswith("claude://"):
            default_slot = store.get_default_slot()
            default_id = default_slot["id"] if default_slot else all_s[0]["id"]
            fg_slot = detect_foreground_browser_slot(all_s, args.slots_dir)
            decision = decide_claude_uri_route(
                all_s,
                slots_dir=args.slots_dir,
                default_slot_id=default_id,
                fg_browser_slot=fg_slot,
            )
            if decision["action"] == "intercept_pick":
                staged_ok = False
                try:
                    data_root_eff = os.path.dirname(os.path.abspath(args.slots_json))
                    stage_pending_claude_uri(args.uri, decision, data_root=data_root_eff)
                    staged_ok = True
                except Exception:
                    staged_ok = False
                if staged_ok:
                    focus_or_open_panel()
                else:
                    _notify_user_and_open_panel(
                        "SBClaude 防串号拦截 (claude:// 回调)",
                        "检测到多个账号槽位且当前无法唯一归属本次登录回调，已拦截自动投递以防 OAuth 串号。\n\n请在打开的 SBClaude 保护台中选择目标槽位并粘贴/定向投递登录链接。",
                    )
                return 0
            sid = str(decision.get("slot_id") or default_id)
            slot_guard.append_slot_log(sid, f"[SmartURI] {decision.get('reason', '自动精准路由 claude:// 回调')}", "INFO", args.slots_dir)
        else:
            default_slot = store.get_default_slot()
            sid = default_slot["id"] if default_slot else all_s[0]["id"]

    if args.launch_cli:
        slot = store.get(sid)
        if not slot:
            return 1
        launch_slot_cli_terminal(slot, args.cwd, slots_json=args.slots_json, slots_dir=args.slots_dir)
        return 0
    try:
        rc = run_slot_watchdog(
            sid,
            slots_json=args.slots_json,
            slots_dir=args.slots_dir,
            guard_only=args.guard_only,
            browser_guard=args.browser_guard,
            uri_arg=args.uri,
        )
    except Exception as exc:
        slot_guard.append_slot_log(sid, f"[Watchdog] 启动异常: {exc}", "ERROR", args.slots_dir)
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
