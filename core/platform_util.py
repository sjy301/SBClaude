"""Cross-platform OS utilities for SBClaude (Windows 10/11 + macOS arm64/x64)."""

from __future__ import annotations

import ctypes
import hashlib
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import webbrowser

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"
MACHINE = platform.machine().lower()
IS_ARM64 = MACHINE in ("arm64", "aarch64")

# Bidirectional Windows TimeZone ID <-> IANA timezone mapping for geo/TZ consistency checks
IANA_TO_WIN_TZ: dict[str, str] = {
    "America/New_York": "Eastern Standard Time",
    "America/Detroit": "Eastern Standard Time",
    "America/Indiana/Indianapolis": "Eastern Standard Time",
    "America/Toronto": "Eastern Standard Time",
    "America/Halifax": "Atlantic Standard Time",
    "America/Chicago": "Central Standard Time",
    "America/Winnipeg": "Central Standard Time",
    "America/Mexico_City": "Central Standard Time (Mexico)",
    "America/Denver": "Mountain Standard Time",
    "America/Boise": "Mountain Standard Time",
    "America/Edmonton": "Mountain Standard Time",
    "America/Phoenix": "US Mountain Standard Time",
    "America/Los_Angeles": "Pacific Standard Time",
    "America/Vancouver": "Pacific Standard Time",
    "America/Anchorage": "Alaskan Standard Time",
    "Pacific/Honolulu": "Hawaiian Standard Time",
    "Europe/London": "GMT Standard Time",
    "Europe/Dublin": "GMT Standard Time",
    "Europe/Lisbon": "GMT Standard Time",
    "Europe/Berlin": "W. Europe Standard Time",
    "Europe/Zurich": "W. Europe Standard Time",
    "Europe/Amsterdam": "W. Europe Standard Time",
    "Europe/Vienna": "W. Europe Standard Time",
    "Europe/Stockholm": "W. Europe Standard Time",
    "Europe/Rome": "W. Europe Standard Time",
    "Europe/Paris": "Romance Standard Time",
    "Europe/Madrid": "Romance Standard Time",
    "Europe/Brussels": "Romance Standard Time",
    "Europe/Warsaw": "Central European Standard Time",
    "Europe/Prague": "Central Europe Standard Time",
    "Asia/Tokyo": "Tokyo Standard Time",
    "Asia/Singapore": "Singapore Standard Time",
    "Asia/Seoul": "Korea Standard Time",
    "Asia/Taipei": "Taipei Standard Time",
    "Asia/Hong_Kong": "China Standard Time",
    "Asia/Shanghai": "China Standard Time",
    "Asia/Manila": "Singapore Standard Time",
    "Asia/Bangkok": "SE Asia Standard Time",
    "Asia/Jakarta": "SE Asia Standard Time",
    "Australia/Sydney": "AUS Eastern Standard Time",
    "Australia/Melbourne": "AUS Eastern Standard Time",
    "Australia/Brisbane": "E. Australia Standard Time",
    "Australia/Perth": "W. Australia Standard Time",
    "Pacific/Auckland": "New Zealand Standard Time",
}

WIN_GEOID_TO_COUNTRY: dict[str, str] = {
    "244": "US",
    "39": "CA",
    "242": "GB",
    "94": "DE",
    "84": "FR",
    "176": "NL",
    "122": "JP",
    "215": "SG",
    "134": "KR",
    "237": "TW",
    "12": "AU",
    "45": "CN",
    "104": "HK",
}

RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_REG_NAME = "SBClaudePanel"
MAC_LAUNCH_AGENT_LABEL = "com.sbclaude.panel"


def _decode_console_bytes(raw: bytes | None) -> str:
    """Decode subprocess bytes cleanly: strict UTF-8 first, then Windows OEM codepage (e.g. cp936 GBK) fallback."""
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if IS_WINDOWS:
        try:
            cp = int(ctypes.windll.kernel32.GetOEMCP())
            if cp > 0:
                return raw.decode(f"cp{cp}", errors="replace")
        except Exception:
            pass
        return raw.decode("mbcs", errors="replace")
    return raw.decode("utf-8", errors="replace")


def run_quiet(cmd: list[str], env: dict[str, str] | None = None, timeout: int = 12) -> subprocess.CompletedProcess:
    """Execute a subprocess without flashing any console window on Windows, with zero GBK/UTF-8 mojibake."""
    kwargs: dict = {
        "capture_output": True,
        "text": False,
        "env": env,
        "timeout": timeout,
    }
    if IS_WINDOWS:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        kwargs["startupinfo"] = si
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    res = subprocess.run(cmd, **kwargs)
    return subprocess.CompletedProcess(
        args=res.args,
        returncode=res.returncode,
        stdout=_decode_console_bytes(res.stdout),
        stderr=_decode_console_bytes(res.stderr),
    )


def get_pythonw_exe() -> str:
    """Return windowless Python executable (pythonw.exe on Windows, sys.executable on macOS)."""
    if IS_WINDOWS:
        pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
        if os.path.isfile(pyw):
            return pyw
    return sys.executable


def get_local_route_ip() -> str:
    """Zero-packet lookup of current default outbound interface IP to detect Wi-Fi/NIC switches."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        return str(s.getsockname()[0] or "")
    except OSError:
        return ""
    finally:
        try:
            s.close()
        except OSError:
            pass


def kill_pid_tree(pid: int) -> bool:
    if not pid or pid <= 0:
        return True
    try:
        if IS_WINDOWS:
            r = run_quiet(["taskkill", "/F", "/PID", str(int(pid)), "/T"], timeout=6)
            return r.returncode == 0
        # macOS / POSIX: walk full descendant process tree (children + grandchildren) so no helper survives reparented to PID 1
        root_pid = int(pid)
        children_map: dict[int, list[int]] = {}
        try:
            ps_res = run_quiet(["ps", "-axo", "pid=,ppid="], timeout=4)
            for ln in ps_res.stdout.splitlines():
                parts = ln.split()
                if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                    children_map.setdefault(int(parts[1]), []).append(int(parts[0]))
        except Exception:
            pass
        tree: list[int] = []
        queue = [root_pid]
        seen = {root_pid}
        while queue:
            cur = queue.pop(0)
            tree.append(cur)
            for ch in children_map.get(cur, ()):
                if ch not in seen and ch != os.getpid():
                    seen.add(ch)
                    queue.append(ch)
        for target_p in reversed(tree):
            try:
                os.kill(target_p, 9)
            except ProcessLookupError:
                pass
            except OSError:
                pass
        return True
    except Exception:
        return False


def get_os_timezone_and_region() -> dict:
    """Return host OS timezone ID/IANA and region country code."""
    if IS_WINDOWS:
        try:
            tz = run_quiet(["tzutil", "/g"], timeout=5).stdout.strip()
            geo_id = ""
            try:
                import winreg
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\International\Geo", 0, winreg.KEY_READ) as k:
                    val, _ = winreg.QueryValueEx(k, "Nation")
                    geo_id = str(val or "").strip()
            except OSError:
                geo_id = ""
            if not geo_id:
                geo_id = run_quiet(
                    ["powershell.exe", "-NoProfile", "-Command", "(Get-WinHomeLocation).GeoId"],
                    timeout=5,
                ).stdout.strip()
            country = WIN_GEOID_TO_COUNTRY.get(geo_id, "")
            return {
                "ok": bool(tz),
                "platform": "windows",
                "tz": tz,
                "geo_id": geo_id,
                "country": country,
                "detail": f"Windows 时区={tz} | GeoId={geo_id} ({country or '未知'})",
            }
        except Exception as exc:
            return {"ok": False, "platform": "windows", "tz": "", "geo_id": "", "country": "", "detail": str(exc)}

    if IS_MACOS:
        try:
            iana = ""
            if os.path.islink("/etc/localtime"):
                target = os.readlink("/etc/localtime")
                if "zoneinfo/" in target:
                    iana = target.split("zoneinfo/", 1)[1].strip()
            locale = run_quiet(["defaults", "read", "-g", "AppleLocale"], timeout=5).stdout.strip()
            country = ""
            if "_" in locale:
                country = locale.split("_", 1)[1].split("@", 1)[0].upper()
            return {
                "ok": bool(iana),
                "platform": "macos",
                "tz": iana,
                "geo_id": locale,
                "country": country,
                "detail": f"macOS 时区={iana or '未知'} | Locale={locale or '未知'} ({country or '未知'})",
            }
        except Exception as exc:
            return {"ok": False, "platform": "macos", "tz": "", "geo_id": "", "country": "", "detail": str(exc)}

    return {"ok": True, "platform": sys.platform, "tz": "", "geo_id": "", "country": "", "detail": "POSIX"}


def compare_os_tz_with_exit_geo(os_info: dict, exit_geo: dict | None) -> dict:
    """Verify host OS timezone & region match the measured exit IP's actual country & IANA timezone."""
    if not exit_geo or not exit_geo.get("country"):
        return {
            "ok": bool(os_info.get("ok")),
            "matched": None,
            "summary": os_info.get("tz") or "待实测出口地理",
            "detail": os_info.get("detail") or "",
            "fix_hint": "",
        }

    exit_cc = str(exit_geo.get("country") or "").upper()
    exit_iana = str(exit_geo.get("timezone") or "").strip()
    os_tz = str(os_info.get("tz") or "").strip()
    os_cc = str(os_info.get("country") or "").upper()

    if exit_geo.get("blocked"):
        return {
            "ok": False,
            "matched": False,
            "summary": f"出口位于受限地区 ({exit_cc})",
            "detail": f"出口归属 {exit_geo.get('summary')} 属于受限区域，请更换住宅代理",
            "fix_hint": "请更换美国/欧洲/日本/新加坡等可用地区住宅代理",
        }

    if IS_WINDOWS:
        expected_win_tz = IANA_TO_WIN_TZ.get(exit_iana, "")
        tz_match = (not expected_win_tz) or (os_tz.lower() == expected_win_tz.lower())
        cc_match = (not os_cc) or (os_cc == exit_cc)
        ok = tz_match and cc_match
        hints: list[str] = []
        if not tz_match and expected_win_tz:
            hints.append(f'同步时区: tzutil /s "{expected_win_tz}"')
        if not cc_match:
            hints.append(f"将 Windows 国家/地区调整为 {exit_cc}")
        return {
            "ok": ok,
            "matched": ok,
            "summary": f"{os_tz} ≈ {exit_iana}" if ok else f"时区/区域不匹配 ({os_tz} vs {exit_iana})",
            "detail": f"系统={os_tz}/{os_cc or os_info.get('geo_id')} | 出口={exit_cc}/{exit_iana} ({exit_geo.get('isp', '')})",
            "fix_hint": "；".join(hints),
        }

    tz_match = (not exit_iana) or (os_tz == exit_iana)
    cc_match = (not os_cc) or (os_cc == exit_cc)
    ok = tz_match and cc_match
    fix_hint = "" if ok else f"sudo systemsetup -settimezone {exit_iana}"
    return {
        "ok": ok,
        "matched": ok,
        "summary": f"{os_tz} == {exit_iana}" if ok else f"时区/区域不匹配 ({os_tz} vs {exit_iana})",
        "detail": f"系统={os_tz}/{os_cc} | 出口={exit_cc}/{exit_iana}",
        "fix_hint": fix_hint,
    }


def build_internal_cmd(module_name: str, extra_args: list[str] | None = None, *, frozen_override: bool | None = None) -> list[str]:
    """Build subprocess argv for internal SBClaude workers in both Lite source mode and Frozen Desktop App mode."""
    args = [str(x) for x in (extra_args or [])]
    is_frozen = bool(getattr(sys, "frozen", False)) if frozen_override is None else bool(frozen_override)
    if is_frozen:
        return [sys.executable, f"--internal-{module_name}", *args]
    core_dir = os.path.dirname(os.path.abspath(__file__))
    return [get_pythonw_exe(), os.path.join(core_dir, f"{module_name}.py"), *args]


def open_app_window(url: str, *, prefer_browser: bool = False) -> bool:
    """Open the control panel in a chromeless standalone app window if Edge/Chrome is installed, else default browser."""
    if prefer_browser:
        webbrowser.open(url)
        return True
    if IS_WINDOWS:
        browser_candidates = [
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Microsoft", "Edge", "Application", "msedge.exe"),
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Google", "Chrome", "Application", "chrome.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "Application", "chrome.exe"),
        ]
        for exe in browser_candidates:
            if exe and os.path.isfile(exe):
                try:
                    subprocess.Popen(
                        [exe, f"--app={url}", "--window-size=1340,860"],
                        creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
                    )
                    return True
                except OSError:
                    pass
    elif IS_MACOS:
        mac_browsers = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ]
        for exe in mac_browsers:
            if os.path.isfile(exe):
                try:
                    subprocess.Popen([exe, f"--app={url}", "--window-size=1340,860"])
                    return True
                except OSError:
                    pass
    webbrowser.open(url)
    return True


def list_installed_chromium_browsers() -> list[dict[str, str]]:
    """Enumerate installed Chromium-based browsers on the host OS for per-slot fingerprint selection."""
    if IS_WINDOWS:
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        lad = os.environ.get("LOCALAPPDATA", "")
        groups = [
            ("edge", "Microsoft Edge", [
                os.path.join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
                os.path.join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
            ]),
            ("chrome", "Google Chrome", [
                os.path.join(pf, "Google", "Chrome", "Application", "chrome.exe"),
                os.path.join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
                os.path.join(lad, "Google", "Chrome", "Application", "chrome.exe"),
            ]),
            ("brave", "Brave Browser", [
                os.path.join(pf, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                os.path.join(lad, "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
            ]),
            ("chromium", "Chromium", [
                os.path.join(lad, "Chromium", "Application", "chrome.exe"),
            ]),
        ]
    elif IS_MACOS:
        groups = [
            ("chrome", "Google Chrome", ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]),
            ("edge", "Microsoft Edge", ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]),
            ("brave", "Brave Browser", ["/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"]),
            ("chromium", "Chromium", ["/Applications/Chromium.app/Contents/MacOS/Chromium"]),
        ]
    else:
        groups = [
            ("chrome", "Google Chrome", [shutil.which("google-chrome") or ""]),
            ("chromium", "Chromium", [shutil.which("chromium") or "", shutil.which("chromium-browser") or ""]),
            ("edge", "Microsoft Edge", [shutil.which("microsoft-edge") or ""]),
            ("brave", "Brave Browser", [shutil.which("brave-browser") or ""]),
        ]

    found: list[dict[str, str]] = []
    for bid, label, paths in groups:
        for exe in paths:
            if exe and os.path.isfile(exe):
                found.append({"id": bid, "label": label, "exe": exe})
                break
    return found


def find_chromium_browser_exe(preferred: str = "auto") -> str:
    """Locate a Chromium-based browser (Edge / Chrome / Brave / Chromium) honoring optional user preference."""
    installed = list_installed_chromium_browsers()
    pref = str(preferred or "auto").strip().lower()
    if pref and pref != "auto":
        for item in installed:
            if item["id"] == pref:
                return item["exe"]
    if installed:
        # On Windows prefer Chrome if installed, otherwise Edge/Brave; or first available
        for want in ("chrome", "edge", "brave", "chromium"):
            for item in installed:
                if item["id"] == want:
                    return item["exe"]
        return installed[0]["exe"]
    return ""


_SAFE_WIN_TZ_RE = re.compile(r"^[A-Za-z0-9 ._-]{3,64}$")
_SAFE_IANA_TZ_RE = re.compile(r"^[A-Za-z_]+/[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)?$")


def resolve_target_os_tz(target_tz: str) -> str:
    """Validate and resolve an IANA or Windows timezone string into the exact host OS timezone ID."""
    clean = str(target_tz or "").strip()
    if not clean:
        raise ValueError("目标时区不能为空")
    if IS_WINDOWS:
        mapped = IANA_TO_WIN_TZ.get(clean, clean)
        if not _SAFE_WIN_TZ_RE.match(mapped):
            raise ValueError(f"不支持或非法的 Windows 时区标识: {clean}")
        return mapped
    if not _SAFE_IANA_TZ_RE.match(clean):
        raise ValueError(f"不支持或非法的 IANA 时区标识: {clean}")
    return clean


def apply_os_timezone(target_tz: str) -> dict:
    """Explicit user-confirmed OS timezone synchronization (Windows tzutil / macOS systemsetup)."""
    resolved = resolve_target_os_tz(target_tz)
    before = get_os_timezone_and_region()

    if IS_WINDOWS:
        r = run_quiet(["tzutil", "/s", resolved], timeout=8)
        if r.returncode != 0:
            safe_tz = resolved.replace("'", "''")
            ps = f"$p = Start-Process -FilePath 'tzutil.exe' -ArgumentList '/s','\"{safe_tz}\"' -Verb RunAs -Wait -WindowStyle Hidden -PassThru; exit $p.ExitCode"
            r2 = run_quiet(["powershell.exe", "-NoProfile", "-Command", ps], timeout=30)
            if r2.returncode != 0:
                raise RuntimeError(f"Windows 时区同步失败（请确认允许管理员 UAC 弹窗）: {(r2.stderr or r.stderr).strip()}")
        after = get_os_timezone_and_region()
        if after.get("tz", "").lower() != resolved.lower():
            raise RuntimeError(f"时区同步未生效（当前={after.get('tz')}，目标={resolved}）")
        return {"ok": True, "before": before.get("tz", ""), "after": after.get("tz", ""), "resolved": resolved}

    if IS_MACOS:
        safe_cmd = f"systemsetup -settimezone {resolved}"
        r = run_quiet(
            ["osascript", "-e", f'do shell script "{safe_cmd}" with administrator privileges'],
            timeout=30,
        )
        if r.returncode != 0:
            raise RuntimeError(f"macOS 时区同步失败（或已取消管理员授权）: {(r.stderr or r.stdout).strip()}")
        after = get_os_timezone_and_region()
        if after.get("tz") and after.get("tz") != resolved:
            raise RuntimeError(f"macOS 时区同步后被系统自动还原（当前={after.get('tz')}，目标={resolved}），请先在系统设置中关闭「自动设置时区」")
        return {"ok": True, "before": before.get("tz", ""), "after": after.get("tz", ""), "resolved": resolved}

    raise RuntimeError("当前操作系统暂不支持一键同步系统时区")


def open_folder_in_file_manager(folder_path: str) -> bool:
    """Open an existing local directory in Windows Explorer or macOS Finder."""
    abs_p = os.path.abspath(folder_path)
    if not os.path.isdir(abs_p):
        raise FileNotFoundError(f"目录不存在: {abs_p}")
    if IS_WINDOWS:
        subprocess.Popen(["explorer.exe", abs_p], creationflags=getattr(subprocess, "DETACHED_PROCESS", 0))
        return True
    if IS_MACOS:
        subprocess.Popen(["open", abs_p])
        return True
    subprocess.Popen(["xdg-open", abs_p])
    return True


def flush_dns_cache() -> dict:
    """Flush local OS DNS resolver cache safely (Windows ipconfig / macOS dscacheutil)."""
    if IS_WINDOWS:
        r = run_quiet(["ipconfig", "/flushdns"], timeout=10)
        ok = r.returncode == 0
        out = (r.stdout or r.stderr or "").strip()
        return {"ok": ok, "detail": out[:200] or ("已刷新 Windows DNS 缓存" if ok else "DNS 刷新失败")}
    if IS_MACOS:
        r = run_quiet(["dscacheutil", "-flushcache"], timeout=10)
        run_quiet(["killall", "-HUP", "mDNSResponder"], timeout=5)
        ok = r.returncode == 0
        return {"ok": ok, "detail": "已刷新 macOS DNS 缓存" if ok else (r.stderr or "DNS 刷新失败")[:200]}
    return {"ok": True, "detail": "当前系统无需额外刷新"}


def find_adspower_exe() -> str:
    if IS_WINDOWS:
        candidates = [
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "AdsPower Global", "AdsPower Global.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "AdsPower Global", "AdsPower Global.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "AdsPower Global", "AdsPower Global.exe"),
            r"D:\AdsPower Global\AdsPower Global.exe",
        ]
        for p in candidates:
            if p and os.path.isfile(p):
                return p
    elif IS_MACOS:
        p = "/Applications/AdsPower Global.app"
        if os.path.exists(p):
            return p
    return ""


def get_autostart_enabled() -> bool:
    if IS_WINDOWS:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_READ) as k:
                val, _ = winreg.QueryValueEx(k, RUN_REG_NAME)
                return bool(str(val or "").strip())
        except OSError:
            return False
    if IS_MACOS:
        plist = os.path.expanduser(f"~/Library/LaunchAgents/{MAC_LAUNCH_AGENT_LABEL}.plist")
        return os.path.isfile(plist)
    return False


def set_autostart_enabled(enabled: bool, panel_script: str) -> bool:
    is_frozen = bool(getattr(sys, "frozen", False))
    if IS_WINDOWS:
        import winreg
        if is_frozen:
            cmd = f'"{sys.executable}" --internal-panel_server --no-browser'
        else:
            runner = get_pythonw_exe()
            cmd = f'"{runner}" "{panel_script}" --no-browser'
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH) as k:
            if enabled:
                winreg.SetValueEx(k, RUN_REG_NAME, 0, winreg.REG_SZ, cmd)
            else:
                try:
                    winreg.DeleteValue(k, RUN_REG_NAME)
                except FileNotFoundError:
                    pass
        return get_autostart_enabled()

    if IS_MACOS:
        from xml.sax.saxutils import escape as _xml_esc
        agents_dir = os.path.expanduser("~/Library/LaunchAgents")
        plist = os.path.join(agents_dir, f"{MAC_LAUNCH_AGENT_LABEL}.plist")
        if enabled:
            os.makedirs(agents_dir, exist_ok=True)
            exe_x = _xml_esc(sys.executable)
            scr_x = _xml_esc(panel_script)
            prog_args = (
                f"    <string>{exe_x}</string>\n    <string>--internal-panel_server</string>\n    <string>--no-browser</string>"
                if is_frozen
                else f"    <string>{exe_x}</string>\n    <string>{scr_x}</string>\n    <string>--no-browser</string>"
            )
            body = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{MAC_LAUNCH_AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
{prog_args}
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
</dict>
</plist>
"""
            with open(plist, "w", encoding="utf-8") as f:
                f.write(body)
            run_quiet(["launchctl", "load", plist], timeout=5)
        else:
            if os.path.isfile(plist):
                run_quiet(["launchctl", "unload", plist], timeout=5)
                backup = plist + ".disabled"
                shutil.move(plist, backup)
        return get_autostart_enabled()
    return False


def acquire_os_mutex(tag: str) -> tuple[bool, object | None, str]:
    """Cross-platform non-blocking OS mutex preventing concurrent template updates."""
    h = hashlib.sha1(os.path.normcase(os.path.abspath(tag)).encode("utf-8")).hexdigest()[:12]
    mname = f"Local\\SBClaudeUpgrade_{h}"
    if IS_WINDOWS:
        k32 = ctypes.windll.kernel32
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        k32.WaitForSingleObject.restype = ctypes.c_uint32
        k32.ReleaseMutex.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = k32.CreateMutexW(None, False, mname)
        if not handle:
            return False, None, "无法创建系统升级互斥锁"
        rc = k32.WaitForSingleObject(handle, 0)
        if rc in (0, 0x80):
            return True, handle, mname
        k32.CloseHandle(handle)
        return False, None, f"另一个进程正在更新模板 ({mname})"

    import fcntl
    lock_dir = os.path.join(os.path.expanduser("~"), ".sbclaude-locks")
    os.makedirs(lock_dir, mode=0o700, exist_ok=True)
    lock_path = os.path.join(lock_dir, f"sbclaude-upgrade-{h}.lock")
    fp = open(lock_path, "w", encoding="utf-8")
    try:
        fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True, fp, lock_path
    except BlockingIOError:
        fp.close()
        return False, None, f"另一个进程正在更新模板 ({lock_path})"


def release_os_mutex(handle: object | None) -> None:
    if not handle:
        return
    if IS_WINDOWS:
        try:
            k32 = ctypes.windll.kernel32
            k32.ReleaseMutex(handle)
            k32.CloseHandle(handle)
        except Exception:
            pass
    else:
        try:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)  # type: ignore[union-attr]
            handle.close()  # type: ignore[union-attr]
        except Exception:
            pass
