"""Per-slot provisioning, 6-dim Fail-Closed gate, dual-probe fallback, geo/TZ check, and firewall verification."""

from __future__ import annotations

import ctypes
import http.client
import ipaddress
import json
import os
import shutil
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import env_cleaner
import platform_util
import slot_mihomo
from slot_proxy import SlotProxyServer

_GEO_LOCK = threading.Lock()

DEFAULT_PROBES = (
    "https://api.ipify.org/",
    "https://api64.ipify.org/",
)
FALLBACK_IPV4_URL = "https://ipv4.icanhazip.com/"
FALLBACK_DUAL_URL = "https://icanhazip.com/"
SKIP_DESKTOP_FILES = frozenset({"claude.exe", "squirrel.exe"})
FW_RULE_SUFFIXES = ("PublicIPv4", "AllIPv6", "LoopbackUDP", "LoopbackOtherPorts")


def append_slot_log(slot_id: str, msg: str, level: str = "INFO", slots_dir: str = config.SLOTS_DIR) -> None:
    paths = config.slot_paths(slot_id, slots_dir)
    os.makedirs(paths["root"], exist_ok=True)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] [{level}] {msg}\n"
    try:
        with open(paths["log_path"], "a", encoding="utf-8") as f:
            f.write(line)
        if os.path.getsize(paths["log_path"]) > 96 * 1024:
            with open(paths["log_path"], "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()[-500:]
            tmp = f"{paths['log_path']}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            os.replace(tmp, paths["log_path"])
    except OSError:
        pass


def get_lock_state(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> dict:
    paths = config.slot_paths(slot_id, slots_dir)
    p = paths["lock_state_path"]
    if not os.path.exists(p):
        return {"locked": True, "reason": "lock_state.json 缺失（Fail-Closed，请执行复检解锁）", "locked_at": "", "unlocked_at": ""}
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("locked"), bool):
            return {"locked": True, "reason": "lock_state.json 格式异常（Fail-Closed）", "locked_at": "", "unlocked_at": ""}
        return {
            "locked": bool(data["locked"]),
            "reason": str(data.get("reason") or ""),
            "locked_at": str(data.get("locked_at") or ""),
            "unlocked_at": str(data.get("unlocked_at") or ""),
        }
    except Exception:
        return {"locked": True, "reason": "lock_state.json 读取失败（Fail-Closed）", "locked_at": "", "unlocked_at": ""}


def set_lock_state(slot_id: str, locked: bool, reason: str = "", slots_dir: str = config.SLOTS_DIR) -> dict:
    paths = config.slot_paths(slot_id, slots_dir)
    os.makedirs(paths["root"], exist_ok=True)
    prev = get_lock_state(slot_id, slots_dir) if os.path.exists(paths["lock_state_path"]) else {}
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    state = {
        "locked": bool(locked),
        "reason": str(reason or ""),
        "locked_at": now if locked else str(prev.get("locked_at") or ""),
        "unlocked_at": str(prev.get("unlocked_at") or "") if locked else now,
    }
    tmp = f"{paths['lock_state_path']}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(tmp, paths["lock_state_path"])
    append_slot_log(slot_id, f"[LockState] {'已拉闸锁定' if locked else '已解除锁定'}: {reason}", "WARN" if locked else "OK", slots_dir)
    return state


def _locale_to_posix_utf8(lang: str) -> str:
    clean = str(lang or "en-US").strip().replace("-", "_")
    if not clean or "_" not in clean:
        return "en_US.UTF-8"
    return f"{clean}.UTF-8"


def ensure_slot_sandbox_env_files(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> dict[str, str]:
    """Create isolated per-slot env directories & blank gitconfig (prevents host ~/.gitconfig personal email leaks)."""
    paths = config.slot_paths(slot_id, slots_dir)
    for d in (
        paths["env_dir"], paths["appdata_dir"], paths["localappdata_dir"], paths["temp_dir"],
        paths["xdg_cache_dir"], paths["xdg_data_dir"], paths["xdg_state_dir"], paths["npm_cache_dir"],
    ):
        os.makedirs(d, exist_ok=True)
    if not os.path.isfile(paths["gitconfig_path"]):
        with open(paths["gitconfig_path"], "w", encoding="utf-8", newline="\n") as f:
            f.write("# SBClaude isolated per-slot gitconfig (blocks host ~/.gitconfig email/proxy leaks)\n")
    return paths


def is_disable_cowork_enabled(prefs_path: str = config.PREFS_JSON) -> bool:
    """Default True: disable Cowork VM/scheduled tasks & host browser bridge to prevent proxy bypass."""
    return bool(config.load_prefs(prefs_path).get("disable_cowork", True))


POISONING_HOST_ENV_KEYS = (
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_CUSTOM_HEADERS",
    "CLAUDE_CODE_CUSTOM_OAUTH_URL",
    "NODE_OPTIONS",
    "ELECTRON_RUN_AS_NODE",
    "SSH_AUTH_SOCK",
)

# Pure cross-environment / leak-surface security keys (never interfere with v19.28495.1+ merged Chat/WebSearch)
COWORK_SECURITY_PREFS = {
    "coworkBrowserToolsEnabled": False,
    "chromeExtensionEnabled": False,
    "claudeInChromeEnabled": False,
    "coworkVmIpv6Enabled": False,
}

# Default Cowork/VM/background-task lock keys: 4 pure security keys + local-device VM lock + 6 scheduled/remote bypass keys.
# Verified against v19.28495.1 app.asar: coworkLocalTasksOff ONLY denies local "device" execution on cowork/coworkRoutines
# (keeps cloud & merged Chat intact), while coworkTabEnabled / coworkWebSearchEnabled are excluded to preserve Chat & WebSearch.
COWORK_DISABLE_PREFS = {
    **COWORK_SECURITY_PREFS,
    "coworkLocalTasksOff": True,
    "coworkScheduledTasksEnabled": False,
    "coworkRemoteScheduledTasksEnabled": False,
    "coworkNewLocalScheduledTasksOff": True,
    "coworkDispatchOff": True,
    "coworkRemoteControlOff": True,
    "ccdScheduledTasksEnabled": False,
}


def seed_desktop_chromium_prefs(user_data_dir: str) -> str:
    """Pre-seed desktop-data/Preferences to disable Chromium DNS prefetching & non-proxied WebRTC UDP."""
    os.makedirs(user_data_dir, exist_ok=True)
    pref_path = os.path.join(user_data_dir, "Preferences")
    prefs: dict = {}
    if os.path.isfile(pref_path):
        try:
            with open(pref_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                prefs = loaded
        except Exception:
            prefs = {}
    changed = False
    dp = prefs.get("dns_prefetching")
    if not isinstance(dp, dict):
        dp = {}
        prefs["dns_prefetching"] = dp
    if dp.get("enabled") is not False:
        dp["enabled"] = False
        changed = True
    net_cfg = prefs.get("net")
    if not isinstance(net_cfg, dict):
        net_cfg = {}
        prefs["net"] = net_cfg
    if net_cfg.get("network_prediction_options") != 2:
        net_cfg["network_prediction_options"] = 2
        changed = True
    wrtc = prefs.get("webrtc")
    if not isinstance(wrtc, dict):
        wrtc = {}
        prefs["webrtc"] = wrtc
    for wk, wv in (
        ("ip_handling_policy", "disable_non_proxied_udp"),
        ("multiple_routes_enabled", False),
        ("nonproxied_udp_enabled", False),
    ):
        if wrtc.get(wk) != wv:
            wrtc[wk] = wv
            changed = True
    if changed or not os.path.isfile(pref_path):
        tmp = f"{pref_path}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(prefs, f, ensure_ascii=False, indent=2)
            os.replace(tmp, pref_path)
        except OSError:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    return pref_path


def required_slot_env(slot: dict, slots_dir: str = config.SLOTS_DIR, blocker_script: str = config.BLOCKER_SCRIPT) -> dict[str, str]:
    paths = config.slot_paths(slot["id"], slots_dir)
    proxy_url = f"http://127.0.0.1:{int(slot['local_port'])}"
    posix_loc = _locale_to_posix_utf8(str(slot.get("lang") or "en-US"))
    # Git on both Windows (Git for Windows MSYS2 sh) and macOS runs GIT_SSH_COMMAND via sh;
    # using `cmd /c` on Windows gets rewritten by MSYS2 to `C:/` and hangs git.
    git_ssh_block = "sh -c 'echo \"[SBClaude] Raw SSH port 22 blocked to prevent host IP leak\" >&2; exit 1'"
    return {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "FTP_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "CLAUDE_CODE_HTTPS_PROXY": proxy_url,
        "CLAUDE_CODE_PROXY_RESOLVES_HOSTS": "1",
        "NODE_USE_ENV_PROXY": "1",
        "GLOBAL_AGENT_HTTP_PROXY": proxy_url,
        "GLOBAL_AGENT_HTTPS_PROXY": proxy_url,
        "npm_config_proxy": proxy_url,
        "npm_config_https_proxy": proxy_url,
        "NPM_CONFIG_CACHE": paths["npm_cache_dir"],
        "PIP_PROXY": proxy_url,
        "UV_HTTP_PROXY": proxy_url,
        "UV_HTTPS_PROXY": proxy_url,
        "YARN_HTTP_PROXY": proxy_url,
        "YARN_HTTPS_PROXY": proxy_url,
        "CLAUDE_CONFIG_DIR": paths["profile_dir"],
        "CURL_HOME": paths["env_dir"],
        "GIT_CONFIG_GLOBAL": paths["gitconfig_path"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_SSH_COMMAND": git_ssh_block,
        "XDG_CACHE_HOME": paths["xdg_cache_dir"],
        "XDG_DATA_HOME": paths["xdg_data_dir"],
        "XDG_STATE_HOME": paths["xdg_state_dir"],
        "DISABLE_TELEMETRY": "1",
        "DO_NOT_TRACK": "1",
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_ERROR_REPORTING": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "BROWSER": blocker_script,
        "TZ": str(slot.get("tz") or "America/Los_Angeles"),
        "LANG": posix_loc,
        "LC_ALL": posix_loc,
    }


def required_permissions_deny() -> list[str]:
    root_fwd = config.REPO_ROOT.replace("\\", "/")
    return [
        f"Edit({root_fwd}/core/**)",
        f"Write({root_fwd}/core/**)",
        f"Edit({root_fwd}/scripts/**)",
        f"Write({root_fwd}/scripts/**)",
        "Bash(*NetFirewallRule*)",
        "Bash(*netsh advfirewall*)",
        "Bash(*netsh winhttp*)",
        "Bash(*pfctl*)",
        "Bash(*clash-verge*)",
        "Bash(*Apply-Firewall-Lock*)",
        "Bash(*Internet Settings*)",
        "Bash(*slot_watchdog*)",
        "Bash(*slot_guard*)",
        "Bash(*panel_server*)",
    ]


def heal_slot_settings_env(slot: dict, slots_dir: str = config.SLOTS_DIR, blocker_script: str = config.BLOCKER_SCRIPT) -> tuple[bool, list[str]]:
    paths = ensure_slot_sandbox_env_files(slot["id"], slots_dir)
    os.makedirs(paths["profile_dir"], exist_ok=True)
    cfg: dict = {}
    if os.path.exists(paths["settings_path"]):
        try:
            with open(paths["settings_path"], "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                cfg = loaded
        except Exception:
            cfg = {}
    env_map = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    expected = required_slot_env(slot, slots_dir=slots_dir, blocker_script=blocker_script)
    healed: list[str] = []
    for k, v in expected.items():
        if env_map.get(k) != v:
            env_map[k] = v
            healed.append(k)
    cfg["env"] = env_map

    perms = cfg.get("permissions") if isinstance(cfg.get("permissions"), dict) else {}
    deny_list = perms.get("deny") if isinstance(perms.get("deny"), list) else []
    deny_set = set(deny_list)
    added = 0
    for rule in required_permissions_deny():
        if rule not in deny_set:
            deny_list.append(rule)
            deny_set.add(rule)
            added += 1
    perms["deny"] = deny_list
    cfg["permissions"] = perms
    if added:
        healed.append(f"permissions.deny(+{added})")

    if healed or not os.path.exists(paths["settings_path"]):
        tmp = f"{paths['settings_path']}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, paths["settings_path"])
        if healed:
            append_slot_log(slot["id"], f"[SettingsGuard] 自动自愈 {len(healed)} 项防封配置", "INFO", slots_dir)
    return True, healed


def heal_slot_desktop_config(
    slot: dict,
    slots_dir: str = config.SLOTS_DIR,
    *,
    disable_cowork: bool | None = None,
    prefs_path: str = config.PREFS_JSON,
) -> dict:
    """Auto-heal desktop-data/claude_desktop_config.json:
    1) Default-disable Cowork VM/scheduled tasks & host Chrome bridge (prevents VM/browser bypasses).
    2) Inject full slot proxy/isolation env into every configured `mcpServers.<name>.env` because
       @modelcontextprotocol/sdk strips HTTP_PROXY/HTTPS_PROXY/NODE_USE_ENV_PROXY/TZ by default.
    3) Report any external MCP server commands outside slots/<id>/ that lack per-exe firewall locks.
    """
    sid = slot["id"]
    paths = ensure_slot_sandbox_env_files(sid, slots_dir)
    os.makedirs(paths["user_data_dir"], exist_ok=True)
    cfg_path = os.path.join(paths["user_data_dir"], "claude_desktop_config.json")
    cfg: dict = {}
    if os.path.isfile(cfg_path):
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                cfg = loaded
        except Exception:
            cfg = {}

    dis_cowork = is_disable_cowork_enabled(prefs_path) if disable_cowork is None else bool(disable_cowork)
    changed: list[str] = []
    prefs = cfg.get("preferences") if isinstance(cfg.get("preferences"), dict) else {}
    # Auto-heal legacy v2.7.0 forced Chat/WebSearch-breaking keys without touching user customizations
    if prefs.get("coworkTabEnabled") is False and prefs.get("coworkWebSearchEnabled") is False:
        for legacy_k in ("coworkTabEnabled", "coworkWebSearchEnabled"):
            prefs.pop(legacy_k, None)
            changed.append(f"pref:cleanup_{legacy_k}")
    if dis_cowork:
        for pk, pv in COWORK_DISABLE_PREFS.items():
            if prefs.get(pk) is not pv:
                prefs[pk] = pv
                changed.append(f"pref:{pk}")
    else:
        for pk, pv in COWORK_DISABLE_PREFS.items():
            if prefs.get(pk) is pv:
                prefs.pop(pk, None)
                changed.append(f"pref:revert_{pk}")
        if prefs.get("coworkTabEnabled") is False:
            prefs.pop("coworkTabEnabled", None)
            changed.append("pref:cleanup_coworkTabEnabled")
    cfg["preferences"] = prefs

    # Isolate coworkUserFilesPath per slot so sibling accounts never share %USERPROFILE%/Claude
    slot_cowork_files = os.path.join(paths["env_dir"], "cowork-files")
    os.makedirs(slot_cowork_files, exist_ok=True)
    if cfg.get("coworkUserFilesPath") != slot_cowork_files:
        cfg["coworkUserFilesPath"] = slot_cowork_files
        changed.append("coworkUserFilesPath")

    # Pre-seed desktop-data/Preferences to disable Chromium DNS prefetching & non-proxied WebRTC UDP
    seed_desktop_chromium_prefs(paths["user_data_dir"])

    # Inject slot proxy & isolation env into every stdio MCP server so MCP SDK cannot strip them
    proxy_url = f"http://127.0.0.1:{int(slot['local_port'])}"
    mcp_env_required = {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "NODE_USE_ENV_PROXY": "1",
        "GLOBAL_AGENT_HTTP_PROXY": proxy_url,
        "GLOBAL_AGENT_HTTPS_PROXY": proxy_url,
        "npm_config_proxy": proxy_url,
        "npm_config_https_proxy": proxy_url,
        "PIP_PROXY": proxy_url,
        "UV_HTTP_PROXY": proxy_url,
        "UV_HTTPS_PROXY": proxy_url,
        "CURL_HOME": paths["env_dir"],
        "GIT_CONFIG_GLOBAL": paths["gitconfig_path"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "TZ": str(slot.get("tz") or "America/Los_Angeles"),
    }
    mcp_servers = cfg.get("mcpServers") if isinstance(cfg.get("mcpServers"), dict) else {}
    slot_root_norm = os.path.normcase(os.path.abspath(paths["root"]))
    external_mcp_warnings: list[dict] = []
    mcp_count = 0
    for srv_name, srv_cfg in mcp_servers.items():
        if not isinstance(srv_cfg, dict):
            continue
        mcp_count += 1
        s_env = srv_cfg.get("env") if isinstance(srv_cfg.get("env"), dict) else {}
        s_changed = False
        for ek, ev in mcp_env_required.items():
            if s_env.get(ek) != ev:
                s_env[ek] = ev
                s_changed = True
        if s_changed:
            srv_cfg["env"] = s_env
            changed.append(f"mcp:{srv_name}")
        cmd_str = str(srv_cfg.get("command") or "").strip()
        if cmd_str:
            cmd_abs = os.path.normcase(os.path.abspath(cmd_str)) if os.path.isabs(cmd_str) else ""
            if not (cmd_abs and cmd_abs.startswith(slot_root_norm + os.sep)):
                external_mcp_warnings.append({"server": str(srv_name), "command": cmd_str})

    if changed or not os.path.isfile(cfg_path):
        tmp = f"{cfg_path}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, cfg_path)
        if changed:
            append_slot_log(
                sid,
                f"[DesktopGuard] 已加固 claude_desktop_config.json (cowork={'禁用' if dis_cowork else '允许'}, 修正 {len(changed)} 项, MCP={mcp_count})",
                "INFO",
                slots_dir,
            )

    return {
        "ok": True,
        "disable_cowork": dis_cowork,
        "healed": changed,
        "mcp_count": mcp_count,
        "external_mcp_warnings": external_mcp_warnings,
    }


def _place_readonly_blocker(
    target_path: str,
    note: str,
    *,
    archive_base_dir: str,
    archive_prefix: str,
) -> tuple[str, str]:
    """Place a read-only placeholder FILE at target_path. If a directory already exists there,
    safely archive it into `<archive_base_dir>/<archive_prefix>-<stamp>/` (NEVER delete!)."""
    archived_to = ""
    if os.path.isdir(target_path):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        arch_dir = os.path.join(archive_base_dir, f"{archive_prefix}-{stamp}")
        os.makedirs(arch_dir, exist_ok=True)
        dst = os.path.join(arch_dir, os.path.basename(target_path))
        _move_with_retry(target_path, dst)
        archived_to = dst
    if not os.path.exists(target_path):
        with open(target_path, "w", encoding="utf-8") as f:
            f.write(note + "\n")
    try:
        os.chmod(target_path, stat.S_IREAD)
        if platform_util.IS_WINDOWS:
            ctypes.windll.kernel32.SetFileAttributesW(target_path, 0x01)
    except Exception:
        pass
    return target_path, archived_to


def ensure_claude_code_blocker_file(
    user_data_dir: str,
    *,
    disable_cowork: bool | None = None,
    prefs_path: str = config.PREFS_JSON,
) -> str:
    """Create read-only placeholder FILEs inside desktop-data/ to prevent unpacking unshielded binaries:
    - `claude-code` -> archived to `claude-code-archive-*` if directory exists
    - When `disable_cowork=True` (default): also block `claude-code-vm`, `vm_bundles`, `ssh-cli-cache`
      (archived to `cowork-disabled-archive-*` if any directory exists)."""
    os.makedirs(user_data_dir, exist_ok=True)
    slot_root = os.path.dirname(os.path.abspath(user_data_dir))
    blocker = ""
    for cc_name in ("claude-code", "claude-code-fixed"):
        bpath, _ = _place_readonly_blocker(
            os.path.join(user_data_dir, cc_name),
            f"SBClaude read-only placeholder: built-in desktop {cc_name} unpacking locked; use slots/<id>/bin/ protected CLI instead",
            archive_base_dir=slot_root,
            archive_prefix="claude-code-archive",
        )
        if cc_name == "claude-code":
            blocker = bpath
    dis_cowork = is_disable_cowork_enabled(prefs_path) if disable_cowork is None else bool(disable_cowork)
    if dis_cowork:
        for name in ("claude-code-vm", "vm_bundles", "ssh-cli-cache"):
            _place_readonly_blocker(
                os.path.join(user_data_dir, name),
                f"SBClaude read-only placeholder: {name} disabled by default to prevent Cowork VM / SSH proxy bypass",
                archive_base_dir=slot_root,
                archive_prefix="cowork-disabled-archive",
            )
    return blocker


def provision_slot_cli(
    slot: dict,
    slots_dir: str = config.SLOTS_DIR,
    cli_source_dir: str = config.DEFAULT_CLI_SOURCE,
    force: bool = False,
) -> dict:
    sid = slot["id"]
    paths = config.slot_paths(sid, slots_dir)
    os.makedirs(paths["bin_dir"], exist_ok=True)
    src_name = "claude-cli-core.exe" if platform_util.IS_WINDOWS else "claude-cli-core"
    src_core = os.path.join(cli_source_dir, src_name)
    if not os.path.isfile(src_core):
        raise FileNotFoundError(f"独立 Claude Code CLI 模板尚未下载，请先在保护台点击下载 CLI 模板: {src_core}")

    copied = False
    archived = ""
    if force and os.path.isfile(paths["cli_exe_path"]):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        archived = os.path.join(paths["root"], f"cli-archive-{stamp}")
        shutil.move(paths["cli_exe_path"], archived)
    if force or not os.path.isfile(paths["cli_exe_path"]):
        shutil.copy2(src_core, paths["cli_exe_path"])
        if not platform_util.IS_WINDOWS:
            os.chmod(paths["cli_exe_path"], 0o755)
        copied = True

    if platform_util.IS_WINDOWS:
        # Place `claude.cmd` shim inside slots/<id>/bin/ (UTF-8 + chcp 65001 for Chinese/non-ASCII install paths)
        shim_path = os.path.join(paths["bin_dir"], "claude.cmd")
        with open(shim_path, "w", encoding="utf-8", newline="") as f:
            f.write(f'@echo off\r\nchcp 65001 >nul\r\n"{paths["cli_exe_path"]}" %*\r\n')
        if config.IS_FROZEN:
            wd_invoke = f'"{sys.executable}" --internal-slot_watchdog'
        else:
            py_cli = sys.executable[:-len("pythonw.exe")] + "python.exe" if sys.executable.lower().endswith("pythonw.exe") else sys.executable
            if not os.path.isfile(py_cli):
                py_cli = sys.executable
            wd_invoke = f'"{py_cli}" "{os.path.join(config.CORE_DIR, "slot_watchdog.py")}"'
        body = (
            "@echo off\r\nchcp 65001 >nul\r\nsetlocal\r\n"
            f'{wd_invoke} --slot "{sid}" --launch-cli --cwd "%CD%."\r\n'
            "endlocal\r\n"
        )
        with open(paths["launch_cli_script"], "w", encoding="utf-8", newline="") as f:
            f.write(body)
    else:
        shim_path = os.path.join(paths["bin_dir"], "claude")
        with open(shim_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(f'#!/usr/bin/env bash\nexec "{paths["cli_exe_path"]}" "$@"\n')
        os.chmod(shim_path, 0o755)
        if config.IS_FROZEN:
            wd_invoke = f'"{sys.executable}" --internal-slot_watchdog'
        else:
            wd_invoke = f'"{sys.executable}" "{os.path.join(config.CORE_DIR, "slot_watchdog.py")}"'
        body = f'#!/usr/bin/env bash\nexec {wd_invoke} --slot "{sid}" --launch-cli --cwd "$PWD" "$@"\n'
        with open(paths["launch_cli_script"], "w", encoding="utf-8", newline="\n") as f:
            f.write(body)
        os.chmod(paths["launch_cli_script"], 0o755)

    heal_slot_settings_env(slot, slots_dir=slots_dir)
    append_slot_log(sid, f"[CLI] 已同步本槽位独立 Claude Code: {paths['cli_exe_name']}", "OK", slots_dir)
    return {"cli_exe_path": paths["cli_exe_path"], "launch_cli_script": paths["launch_cli_script"], "copied": copied, "archived": archived}


def provision_slot_files(
    slot: dict,
    slots_dir: str = config.SLOTS_DIR,
    source_desktop_dir: str | None = None,
) -> dict:
    sid = slot["id"]
    paths = config.slot_paths(sid, slots_dir)
    for d in (
        paths["root"], paths["desktop_dir"], paths["bin_dir"],
        paths["user_data_dir"], paths["profile_dir"],
        paths["appdata_dir"], paths["localappdata_dir"], paths["temp_dir"],
    ):
        os.makedirs(d, exist_ok=True)

    src = source_desktop_dir or slot.get("desktop_source") or config.DEFAULT_DESKTOP_SOURCE
    copied = False
    if not os.path.exists(paths["exe_path"]):
        if platform_util.IS_WINDOWS:
            src_core = os.path.join(src, "claude-core.exe")
            if os.path.isfile(src_core):
                for entry in os.listdir(src):
                    if entry.lower() in SKIP_DESKTOP_FILES:
                        continue
                    sp = os.path.join(src, entry)
                    if os.path.normcase(sp) == os.path.normcase(src_core):
                        shutil.copy2(sp, paths["exe_path"])
                        copied = True
                        continue
                    dp = os.path.join(paths["desktop_dir"], entry)
                    if os.path.isdir(sp):
                        shutil.copytree(sp, dp, dirs_exist_ok=True)
                    else:
                        shutil.copy2(sp, dp)
        else:
            src_app = os.path.join(src, "Claude.app")
            dst_app = os.path.join(paths["desktop_dir"], "Claude.app")
            if os.path.isdir(src_app) and not os.path.exists(dst_app):
                stage_app = os.path.join(paths["desktop_dir"], f".Claude.app.tmp.{uuid.uuid4().hex[:6]}")
                try:
                    shutil.copytree(src_app, stage_app, symlinks=True)
                    os.replace(stage_app, dst_app)
                    copied = True
                except Exception:
                    shutil.rmtree(stage_app, ignore_errors=True)
                    if not os.path.exists(dst_app):
                        raise

    # Persist synced template version metadata inside slots/<id>/desktop/slot-version.json
    if copied:
        tpl_meta = os.path.join(src, "template-meta.json")
        ver_info = {"synced_at": time.strftime("%Y-%m-%d %H:%M:%S"), "version": "", "sha1": ""}
        if os.path.isfile(tpl_meta):
            try:
                with open(tpl_meta, "r", encoding="utf-8") as f:
                    tm = json.load(f)
                if isinstance(tm, dict):
                    ver_info["version"] = str(tm.get("version") or "")
                    ver_info["sha1"] = str(tm.get("sha1") or "")
            except Exception:
                pass
        try:
            with open(os.path.join(paths["desktop_dir"], "slot-version.json"), "w", encoding="utf-8") as vf:
                json.dump(ver_info, vf, ensure_ascii=False, indent=2)
        except OSError:
            pass

    heal_slot_settings_env(slot, slots_dir=slots_dir)
    ensure_claude_code_blocker_file(paths["user_data_dir"])
    heal_slot_desktop_config(slot, slots_dir=slots_dir)
    cli_copied = False
    cli_core = os.path.join(config.DEFAULT_CLI_SOURCE, "claude-cli-core.exe" if platform_util.IS_WINDOWS else "claude-cli-core")
    if os.path.isfile(cli_core):
        try:
            cli_copied = bool(provision_slot_cli(slot, slots_dir=slots_dir).get("copied"))
        except Exception:
            pass
    if not os.path.exists(paths["lock_state_path"]):
        set_lock_state(sid, False, "新建槽位初始化完成", slots_dir=slots_dir)
    append_slot_log(sid, f"[Provision] 槽位初始化完成 (desktop_ready={os.path.exists(paths['exe_path'])}, cli={cli_copied})", "OK", slots_dir)
    return {"exe_path": paths["exe_path"], "copied": copied, "cli_copied": cli_copied}


def _move_with_retry(src: str, dst: str, retries: int = 6, delay: float = 0.35) -> None:
    last_err: Exception | None = None
    for idx in range(retries):
        try:
            shutil.move(src, dst)
            return
        except OSError as exc:
            last_err = exc
            if idx + 1 < retries:
                time.sleep(delay)
    if last_err is not None:
        raise last_err


def rebuild_slot_desktop(slot: dict, slots_dir: str = config.SLOTS_DIR, source_desktop_dir: str | None = None) -> dict:
    sid = slot["id"]
    paths = config.slot_paths(sid, slots_dir)
    src = source_desktop_dir or config.DEFAULT_DESKTOP_SOURCE
    check_file = os.path.join(src, "claude-core.exe") if platform_util.IS_WINDOWS else os.path.join(src, "Claude.app")
    if not os.path.exists(check_file):
        raise FileNotFoundError(f"独立官方桌面端模板未就绪，请先点击下载桌面模板: {src}")
    archived = ""
    if os.path.isdir(paths["desktop_dir"]):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        archived = os.path.join(paths["root"], f"desktop-archive-{stamp}")
        _move_with_retry(paths["desktop_dir"], archived)
    res = provision_slot_files(slot, slots_dir=slots_dir, source_desktop_dir=src)
    append_slot_log(sid, f"[Rebuild] 已同步最新独立桌面模板 (旧副本归档至 {os.path.basename(archived) or '无'})", "OK", slots_dir)
    return {"exe_path": res["exe_path"], "archived": archived}


def is_local_port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _fetch_single_probe_ip(local_port: int, url: str, *, timeout: float = 10.0, ssl_context: ssl.SSLContext | None = None) -> tuple[str | None, str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    rel_path = parsed.path or "/"
    if parsed.query:
        rel_path += "?" + parsed.query
    conn: http.client.HTTPConnection | None = None
    try:
        if scheme == "https":
            ctx = ssl_context or ssl.create_default_context()
            conn = http.client.HTTPSConnection("127.0.0.1", int(local_port), timeout=timeout, context=ctx)
            conn.set_tunnel(host, port)
            req_target = rel_path
        elif scheme == "http":
            conn = http.client.HTTPConnection("127.0.0.1", int(local_port), timeout=timeout)
            req_target = url
        else:
            return None, f"不支持的探测协议: {scheme}"
        conn.request("GET", req_target, headers={"Host": host if port in (80, 443) else f"{host}:{port}", "Cache-Control": "no-cache", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(256).decode("utf-8", errors="replace").strip()
        if resp.status != 200:
            return None, f"HTTP {resp.status}"
        if body.startswith("{"):
            body = str(json.loads(body).get("ip") or "").strip()
        return body, ""
    except Exception as exc:
        return None, f"探测失败 ({url}): {exc}"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def probe_exit_ip_via_local_port(
    local_port: int,
    *,
    probe_urls: tuple[str, str] = DEFAULT_PROBES,
    fallback_ipv4_url: str | None = FALLBACK_IPV4_URL,
    fallback_dual_url: str | None = FALLBACK_DUAL_URL,
    timeout: float = 10.0,
    ssl_context: ssl.SSLContext | None = None,
    allow_non_public: bool = False,
) -> dict:
    t0 = time.monotonic()
    ip1, err1 = _fetch_single_probe_ip(local_port, probe_urls[0], timeout=timeout, ssl_context=ssl_context)
    used_fallback = False
    if ip1 is None and fallback_ipv4_url and (probe_urls == DEFAULT_PROBES or fallback_ipv4_url != FALLBACK_IPV4_URL):
        fb_ip, fb_err = _fetch_single_probe_ip(local_port, fallback_ipv4_url, timeout=timeout, ssl_context=ssl_context)
        if fb_ip is not None:
            ip1, err1, used_fallback = fb_ip, "", True
        else:
            err1 = f"{err1} | 备用探针失败: {fb_err}"
    if ip1 is None:
        return {"ok": False, "ip": None, "error": err1}

    ip2, err2 = _fetch_single_probe_ip(local_port, probe_urls[1], timeout=timeout, ssl_context=ssl_context)
    if ip2 is None and fallback_dual_url and (probe_urls == DEFAULT_PROBES or fallback_dual_url != FALLBACK_DUAL_URL):
        fb2_ip, fb2_err = _fetch_single_probe_ip(local_port, fallback_dual_url, timeout=timeout, ssl_context=ssl_context)
        if fb2_ip is not None:
            ip2, err2, used_fallback = fb2_ip, "", True
        else:
            err2 = f"{err2} | 双栈备用探针失败: {fb2_err}"
    if ip2 is None:
        return {"ok": False, "ip": None, "error": err2}

    ms = int((time.monotonic() - t0) * 1000)
    if ip1 != ip2:
        return {"ok": False, "ip": None, "ms": ms, "drift_detected": True, "error": f"双接口出口不一致 ({[ip1, ip2]})，疑似分流或 IPv6 泄露"}
    if not allow_non_public and not config.is_public_ipv4(ip1):
        return {"ok": False, "ip": ip1, "ms": ms, "drift_detected": True, "error": f"实测结果不是公网 IPv4: {ip1}"}
    return {"ok": True, "ip": ip1, "ms": ms, "fallback": used_fallback, "drift_detected": False, "error": ""}


def assess_ip_purity(entry: dict) -> dict:
    """Classify exit IP registration suitability from geo/hosting/proxy telemetry."""
    out = dict(entry)
    if not out.get("countryCode") and out.get("country"):
        out["countryCode"] = out["country"]
    blocked = bool(out.get("blocked"))
    hosting = bool(out.get("hosting"))
    is_proxy = bool(out.get("proxy"))
    reasons: list[str] = []
    if blocked:
        reasons.append(f"受限国家/地区 ({out.get('countryCode') or out.get('country')})")
        purity, label = "risk", "受限高危"
    else:
        if hosting:
            reasons.append("被识别为机房/数据中心(Hosting) IP，注册易触发风控")
        if is_proxy:
            reasons.append("已被公开库标记为代理/VPN(Proxy) IP")
        if reasons:
            purity, label = "warn", "机房/代理预警"
        elif "hosting" in out or "proxy" in out:
            purity, label = "clean", "住宅纯净"
        else:
            purity, label = "unknown", "待测纯净度"
    out["purity"] = purity
    out["purity_label"] = label
    out["purity_reasons"] = reasons
    return out


def _fetch_geo_via_ipwho(local_port: int, clean_ip: str, timeout: float = 8.0) -> dict | None:
    """HTTPS fallback geo lookup via ipwho.is when ip-api.com is rate-limited (429) or unreachable."""
    conn: http.client.HTTPSConnection | None = None
    try:
        conn = http.client.HTTPSConnection("127.0.0.1", int(local_port), timeout=timeout, context=ssl.create_default_context())
        conn.set_tunnel("ipwho.is", 443)
        conn.request("GET", f"/{clean_ip}", headers={"Host": "ipwho.is", "Accept": "application/json", "Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        data = json.loads(resp.read(8192).decode("utf-8", errors="replace"))
        if not data.get("success"):
            return None
        cc = str(data.get("country_code") or "").upper()
        if not cc:
            return None
        conn_info = data.get("connection") if isinstance(data.get("connection"), dict) else {}
        tz_info = data.get("timezone") if isinstance(data.get("timezone"), dict) else {}
        isp = str(conn_info.get("isp") or conn_info.get("org") or "")
        org = str(conn_info.get("org") or "")
        asn = str(conn_info.get("asn") or "")
        region = str(data.get("region") or "")
        city = str(data.get("city") or "")
        tz = str(tz_info.get("id") or "")
        blocked = cc in config.BLOCKED_COUNTRIES
        return assess_ip_purity({
            "ok": not blocked,
            "blocked": blocked,
            "ip": clean_ip,
            "country": cc,
            "countryCode": cc,
            "region": region,
            "city": city,
            "timezone": tz,
            "isp": isp,
            "org": org,
            "as": f"AS{asn}" if asn else "",
            "lat": data.get("latitude"),
            "lon": data.get("longitude"),
            "geo_source": "ipwho",
            "summary": f"{cc} · {region}/{city} · {isp}".strip(" ·/"),
            "ts": time.time(),
        })
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def fetch_exit_ip_geo(
    local_port: int,
    ip: str,
    *,
    cache_file: str | None = None,
    geo_url_override: str | None = None,
    timeout: float = 8.0,
    force_refresh: bool = False,
) -> dict:
    clean_ip = str(ip or "").strip()
    if not clean_ip:
        return {"ok": False, "blocked": False, "error": "缺少出口 IP"}
    cache_file = config.GEO_CACHE_FILE if cache_file is None else cache_file
    now = time.time()
    with _GEO_LOCK:
        cache: dict = {}
        if cache_file and os.path.isfile(cache_file):
            try:
                with open(cache_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    cache = loaded
            except Exception:
                pass
        cached = cache.get(clean_ip)
    if (
        not force_refresh
        and isinstance(cached, dict)
        and (now - float(cached.get("ts", 0))) < 24 * 3600
        and not geo_url_override
        and "hosting" in cached
    ):
        return assess_ip_purity(cached)

    url = geo_url_override or f"http://ip-api.com/json/{clean_ip}?fields=status,countryCode,regionName,city,timezone,isp,org,as,lat,lon,proxy,hosting,mobile"
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or "ip-api.com"
    port = parsed.port or 80
    conn: http.client.HTTPConnection | None = None
    entry: dict | None = None
    primary_err = ""
    try:
        conn = http.client.HTTPConnection("127.0.0.1", int(local_port), timeout=timeout)
        conn.request("GET", url, headers={"Host": host if port == 80 else f"{host}:{port}", "Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 200:
            primary_err = f"HTTP {resp.status}"
        else:
            data = json.loads(resp.read(4096).decode("utf-8", errors="replace"))
            if data.get("status") != "success":
                primary_err = f"地理查询失败: {data}"
            else:
                cc = str(data.get("countryCode") or "").upper()
                region = str(data.get("regionName") or "")
                city = str(data.get("city") or "")
                tz = str(data.get("timezone") or "")
                isp = str(data.get("isp") or "")
                org = str(data.get("org") or "")
                asn = str(data.get("as") or "")
                lat = data.get("lat")
                lon = data.get("lon")
                is_proxy = bool(data.get("proxy", False))
                hosting = bool(data.get("hosting", False))
                mobile = bool(data.get("mobile", False))
                blocked = cc in config.BLOCKED_COUNTRIES
                entry = assess_ip_purity({
                    "ok": not blocked,
                    "blocked": blocked,
                    "ip": clean_ip,
                    "country": cc,
                    "countryCode": cc,
                    "region": region,
                    "city": city,
                    "timezone": tz,
                    "isp": isp,
                    "org": org,
                    "as": asn,
                    "lat": lat,
                    "lon": lon,
                    "proxy": is_proxy,
                    "hosting": hosting,
                    "mobile": mobile,
                    "summary": f"{cc} · {region}/{city} · {isp}".strip(" ·/"),
                    "ts": now,
                })
    except Exception as exc:
        primary_err = str(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    if entry is None and not geo_url_override:
        entry = _fetch_geo_via_ipwho(local_port, clean_ip, timeout=timeout)

    if entry is None:
        return {"ok": False, "blocked": False, "error": primary_err or "地理查询失败"}

    if cache_file and not geo_url_override:
        with _GEO_LOCK:
            latest_cache: dict = {}
            if os.path.isfile(cache_file):
                try:
                    with open(cache_file, "r", encoding="utf-8") as f:
                        loaded = json.load(f)
                    if isinstance(loaded, dict):
                        latest_cache = loaded
                except Exception:
                    pass
            latest_cache[clean_ip] = entry
            try:
                tmp = f"{cache_file}.tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(latest_cache, f, ensure_ascii=False, indent=2)
                os.replace(tmp, cache_file)
            except OSError:
                pass
    return entry


def get_cached_geo(ip: str, cache_file: str | None = None) -> dict | None:
    cache_file = config.GEO_CACHE_FILE if cache_file is None else cache_file
    if not ip or not os.path.isfile(cache_file):
        return None
    try:
        with open(cache_file, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict) and isinstance(loaded.get(ip), dict):
            return assess_ip_purity(loaded[ip])
    except Exception:
        pass
    return None


def detect_upstream_exit_ip(
    upstream_raw: str,
    *,
    probe_urls: tuple[str, str] = DEFAULT_PROBES,
    timeout: float = 12.0,
    ssl_context: ssl.SSLContext | None = None,
    allow_non_public: bool = False,
    allow_loopback_targets: bool = False,
) -> dict:
    upstream = config.parse_upstream_proxy(upstream_raw)
    srv = SlotProxyServer(0, upstream, allow_loopback_targets=allow_loopback_targets)
    th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
    th.start()
    try:
        res = probe_exit_ip_via_local_port(srv.bound_port, probe_urls=probe_urls, timeout=timeout, ssl_context=ssl_context, allow_non_public=allow_non_public)
        if res.get("ok") and res.get("ip") and probe_urls == DEFAULT_PROBES:
            res["geo"] = fetch_exit_ip_geo(srv.bound_port, res["ip"])
        return res
    finally:
        srv.shutdown_and_sever()
        th.join(timeout=2.0)


def evaluate_sub_direct_gate(probe_res: dict) -> dict:
    """Evaluate whether a direct airport subscription node can be released and locked to its exit IP."""
    ok = bool(probe_res.get("ok"))
    ip = str(probe_res.get("ip") or "").strip()
    geo = probe_res.get("geo") if isinstance(probe_res.get("geo"), dict) else {}
    blocked = bool(geo.get("blocked"))
    purity = str(geo.get("purity") or "unknown")
    anthropic_ok = probe_res.get("anthropic_ok")
    anthropic_detail = str(probe_res.get("anthropic_detail") or "")
    warnings: list[str] = []

    if not ok or not ip:
        return {
            "allow_release": False,
            "blocked_region": False,
            "verdict": "blocked",
            "require_risk_confirm": True,
            "warnings": [str(probe_res.get("error") or "节点无法连通或双源出口不一致")],
            "summary": f"检测未通过：{probe_res.get('error') or '节点不通或存在分流泄露'}，禁止放行",
        }

    cc = str(geo.get("countryCode") or geo.get("country") or "").upper()
    if blocked:
        return {
            "allow_release": False,
            "blocked_region": True,
            "verdict": "blocked",
            "require_risk_confirm": True,
            "warnings": [f"该节点出口位于 Anthropic 受限地区 ({cc or '受限区'})，Fail-Closed 硬性禁止放行"],
            "summary": f"硬拦截：出口 {ip} 位于受限地区 ({cc})，严禁用于 Claude",
        }
    if not geo.get("ok") or not cc:
        err_note = str(geo.get("error") or "归属地服务限流或超时")
        return {
            "allow_release": False,
            "blocked_region": False,
            "verdict": "blocked",
            "require_risk_confirm": True,
            "warnings": [f"未能验证出口 {ip} 的归属国家/地区（{err_note}），为防受限区漏放，Fail-Closed 禁止放行，请重试检测或更换节点"],
            "summary": f"归属地核验失败（{err_note}），Fail-Closed 禁止盲目放行",
        }

    for reason in (geo.get("purity_reasons") or []):
        warnings.append(str(reason))
    if anthropic_ok is False:
        warnings.append(f"Anthropic/Claude 网关检测异常：{anthropic_detail or '可能触发 Cloudflare 质询或拒绝'}")
    warnings.append("机场订阅节点通常为多人共享 IP 且运营商可能不定期更换出口；保存后将硬锁定此出口 IP，一旦节点换 IP 会自动拉闸防串号")

    verdict = "warn" if (purity in ("warn", "risk") or anthropic_ok is False) else "pass"
    region_txt = f"{cc}{(' · ' + geo['city']) if geo.get('city') else ''}" if cc else "支持地区"
    summary = (
        f"出口 {ip} ({region_txt}) 可连通，已检出机房/共享/CF 风险，需手动勾选确认后才放行并锁定此 IP"
        if verdict == "warn"
        else f"出口 {ip} ({region_txt}) 检测通过且非受限区，勾选确认风险即可放行并锁定此 IP"
    )
    return {
        "allow_release": True,
        "blocked_region": False,
        "verdict": verdict,
        "require_risk_confirm": True,
        "warnings": warnings,
        "summary": summary,
    }


def detect_mihomo_exit_ip(
    proxies_yaml: str,
    *,
    probe_urls: tuple[str, str] = DEFAULT_PROBES,
    timeout: float = 14.0,
    ssl_context: ssl.SSLContext | None = None,
    allow_non_public: bool = False,
    check_anthropic: bool = False,
) -> dict:
    port = slot_mihomo.pick_ephemeral_port()
    with tempfile.TemporaryDirectory(prefix="sbclaude-mh-probe-", ignore_cleanup_errors=True) as tmpdir:
        runner = slot_mihomo.ManagedMihomoProcess(port, proxies_yaml, tmpdir)
        runner.start(wait_timeout=8.0)
        try:
            res = probe_exit_ip_via_local_port(port, probe_urls=probe_urls, timeout=timeout, ssl_context=ssl_context, allow_non_public=allow_non_public)
            if res.get("ok") and res.get("ip") and probe_urls == DEFAULT_PROBES:
                res["geo"] = fetch_exit_ip_geo(port, res["ip"])
            if check_anthropic and res.get("ok"):
                import slot_audit as _sa
                a_ok, a_detail = _sa.probe_anthropic_endpoints_via_local_port(port, timeout=min(timeout, 9.0))
                res["anthropic_ok"] = bool(a_ok)
                res["anthropic_detail"] = a_detail
            return res
        finally:
            runner.stop()


def discover_slot_exes(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> list[str]:
    paths = config.slot_paths(slot_id, slots_dir)
    found: list[str] = []
    for base in (paths["desktop_dir"], paths["user_data_dir"], paths["bin_dir"], paths["env_dir"], paths["profile_dir"]):
        if not os.path.isdir(base):
            continue
        for root, _, files in os.walk(base):
            for fn in files:
                if platform_util.IS_WINDOWS:
                    if fn.lower().endswith(".exe"):
                        found.append(os.path.join(root, fn))
                else:
                    full = os.path.join(root, fn)
                    if os.access(full, os.X_OK) and not os.path.isdir(full):
                        found.append(full)
    return sorted(found, key=str.lower)


def validate_fw_rule_fields(
    suffix: str,
    protocol: str,
    rports: str,
    raddrs: str,
    allowed_port: int,
    *,
    direction: str = "Outbound",
    profile: str = "Any",
) -> bool:
    if str(direction or "").strip().lower() != "outbound":
        return False
    prof_low = str(profile or "").strip().lower()
    if prof_low != "any" and not ({"domain", "private", "public"}.issubset({p.strip() for p in prof_low.split(",")})):
        return False
    proto = str(protocol or "").strip().upper()
    addr_set = {x.strip().lower() for x in str(raddrs or "").split(",") if x.strip()}
    port_set = {x.strip() for x in str(rports or "").split(",") if x.strip()}
    loopback_ok = bool(addr_set & {"127.0.0.0/255.0.0.0", "127.0.0.0/8"})
    if suffix == "PublicIPv4":
        return {"0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255"}.issubset(addr_set)
    if suffix == "AllIPv6":
        if addr_set & {"::/0", "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "0:0:0:0:0:0:0:0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}:
            return True
        for tok in addr_set:
            if "-" in tok:
                lo, hi = tok.split("-", 1)
                try:
                    if int(ipaddress.IPv6Address(lo.strip())) == 0 and int(ipaddress.IPv6Address(hi.strip())) == (1 << 128) - 1:
                        return True
                except ValueError:
                    pass
        return False
    if suffix == "LoopbackUDP":
        return proto == "UDP" and loopback_ok
    if suffix == "LoopbackOtherPorts":
        return proto == "TCP" and loopback_ok and (port_set == set(config.complement_tcp_port_ranges(allowed_port)))
    return False


def check_slot_firewall(slot_id: str, allowed_port: int, slots_dir: str = config.SLOTS_DIR) -> dict:
    sid = config.validate_slot_id(slot_id)
    exes = discover_slot_exes(sid, slots_dir)
    if not exes:
        return {"ok": False, "summary": "待下载桌面模板", "detail": "请先下载独立官方桌面端模板并初始化槽位", "covered": 0, "total": 0}

    if not platform_util.IS_WINDOWS:
        # macOS PF anchor check: inspect kernel PF when permitted; on non-root Permission denied, verify anchor & pf.conf installation
        pf_enabled = False
        pf_perm_denied = False
        if platform_util.IS_MACOS:
            info_res = platform_util.run_quiet(["pfctl", "-s", "info"], timeout=5)
            info_txt = (info_res.stdout + info_res.stderr).lower()
            pf_enabled = (info_res.returncode == 0) and ("status: enabled" in info_txt)
            pf_perm_denied = (info_res.returncode != 0) and ("permission denied" in info_txt or "operation not permitted" in info_txt)
        res = platform_util.run_quiet(["pfctl", "-a", f"sbclaude/{sid}", "-sr"], timeout=5)
        res_txt = (res.stdout + res.stderr).lower()
        if res.returncode != 0 and ("permission denied" in res_txt or "operation not permitted" in res_txt):
            pf_perm_denied = True
        pf_active = pf_enabled and (res.returncode == 0) and bool(res.stdout.strip())
        pf_configured = False
        if not pf_active and pf_perm_denied and platform_util.IS_MACOS:
            anchor_file = f"/etc/pf.anchors/sbclaude.{sid}"
            pf_conf = "/etc/pf.conf"
            try:
                if os.path.isfile(anchor_file):
                    atxt = open(anchor_file, "r", encoding="utf-8", errors="ignore").read()
                    if ("# disabled" not in atxt.lower()) and ("block out quick" in atxt):
                        ctext = open(pf_conf, "r", encoding="utf-8", errors="ignore").read() if os.path.isfile(pf_conf) else ""
                        if f'load anchor "sbclaude/{sid}"' in ctext:
                            pf_configured = True
            except OSError:
                pass
        effective_pf = pf_active or pf_configured
        return {
            "ok": True,
            "pf_active": effective_pf,
            "summary": (
                "PF 锚点已内核激活" if pf_active
                else ("PF 锚点已安装（非 root 无法读 /dev/pf 实况）" if pf_configured else "进程代理+lsof强锁 (PF 未激活)")
            ),
            "detail": f"macOS 槽位二进制 {len(exes)} 个 | PF={'内核已激活' if pf_active else ('已写入锚点/需root读实况' if pf_configured else '未安装/请运行 apply_pf_lock.sh')}",
            "covered": len(exes),
            "total": len(exes),
        }

    prefix = f"SBClaude_{sid}_"
    ps = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$OutputEncoding = [System.Text.Encoding]::UTF8; "
        f"$rules = Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue | "
        f"Where-Object {{ $_.DisplayName -like '{prefix}*' }}; "
        f"foreach ($r in $rules) {{ "
        f"$app = ($r | Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue).Program; "
        f"$pf = $r | Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue; "
        f"$af = $r | Get-NetFirewallAddressFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue; "
        f"$rp = if ($pf) {{ $pf.RemotePort -join ',' }} else {{ '' }}; "
        f"$pr = if ($pf) {{ $pf.Protocol }} else {{ '' }}; "
        f"$ra = if ($af) {{ $af.RemoteAddress -join ',' }} else {{ '' }}; "
        f"Write-Output ('RULE|' + $r.DisplayName + '|' + $r.Enabled + '|' + $r.Action + '|' + $r.Direction + '|' + $r.Profile + '|' + $app + '|' + $pr + '|' + $rp + '|' + $ra) "
        f"}}; "
        f"$off = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object {{ -not $_.Enabled }} | Select-Object -ExpandProperty Name); "
        f"Write-Output ('PROFILES_OFF|' + ($off -join ','))"
    )
    try:
        res = platform_util.run_quiet(["powershell.exe", "-NoProfile", "-Command", ps], timeout=12)
    except Exception as exc:
        return {"ok": False, "summary": "防火墙查询失败", "detail": str(exc), "covered": 0, "total": len(exes)}

    covered_map: dict[str, set[str]] = {}
    profiles_off: list[str] = []
    for ln in res.stdout.splitlines():
        if ln.startswith("PROFILES_OFF|"):
            raw_off = ln.split("|", 1)[1].strip()
            profiles_off = [x for x in raw_off.split(",") if x]
        elif ln.startswith("RULE|"):
            parts = ln.split("|")
            if len(parts) < 10:
                continue
            rname, enabled, action, direction, profile, prog, proto, rports, raddrs = parts[1:10]
            if enabled.lower() != "true" or action.lower() != "block" or not prog:
                continue
            norm_prog = os.path.normcase(prog)
            for suf in FW_RULE_SUFFIXES:
                if rname.startswith(f"{prefix}Block_{suf}_") and validate_fw_rule_fields(
                    suf, proto, rports, raddrs, allowed_port, direction=direction, profile=profile
                ):
                    covered_map.setdefault(norm_prog, set()).add(suf)

    missing = [p for p in exes if len(covered_map.get(os.path.normcase(p), set())) < len(FW_RULE_SUFFIXES)]
    ok = (len(profiles_off) == 0) and (len(missing) == 0)
    summary = (
        f"防火墙未全开 ({','.join(profiles_off)})" if profiles_off
        else (f"未上锁 ({len(exes) - len(missing)}/{len(exes)})" if missing else f"已死锁 (仅放行 :{allowed_port})")
    )
    return {
        "ok": ok,
        "summary": summary,
        "detail": f"全字段校验覆盖 {len(exes) - len(missing)}/{len(exes)} | 排除端口={allowed_port} | 关闭配置={profiles_off or '无'}",
        "covered": len(exes) - len(missing),
        "total": len(exes),
        "missing": missing,
    }


def get_exit_history_48h_count(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> int:
    paths = config.slot_paths(slot_id, slots_dir)
    if not os.path.exists(paths["history_path"]):
        return 0
    now = time.time()
    try:
        with open(paths["history_path"], "r", encoding="utf-8") as f:
            rows = json.load(f)
        return len({r["ip"] for r in rows if isinstance(r, dict) and now - float(r.get("ts", 0)) <= 48 * 3600 and r.get("ip")})
    except Exception:
        return 0


def record_exit_history(slot_id: str, ip: str, slots_dir: str = config.SLOTS_DIR) -> int:
    paths = config.slot_paths(slot_id, slots_dir)
    now = time.time()
    rows: list[dict] = []
    if os.path.exists(paths["history_path"]):
        try:
            with open(paths["history_path"], "r", encoding="utf-8") as f:
                rows = json.load(f)
        except Exception:
            rows = []
    rows = [r for r in rows if isinstance(r, dict) and now - float(r.get("ts", 0)) <= 48 * 3600]
    rows.append({"ts": now, "at": time.strftime("%Y-%m-%d %H:%M:%S"), "ip": ip})
    rows = rows[-200:]
    try:
        with open(paths["history_path"], "w", encoding="utf-8") as f:
            json.dump(rows, f, ensure_ascii=False, indent=2)
    except OSError:
        pass
    return len({r["ip"] for r in rows})


def run_six_dim_gate(
    slot: dict,
    all_slots: list[dict],
    *,
    slots_dir: str = config.SLOTS_DIR,
    require_firewall: bool = True,
    require_desktop: bool = True,
    strict_mode: bool = False,
    disable_cowork: bool | None = None,
    ignore_lock_state: bool = False,
    probe_urls: tuple[str, str] = DEFAULT_PROBES,
    ssl_context: ssl.SSLContext | None = None,
    allow_non_public: bool = False,
    os_tz_override: dict | None = None,
    residue_override: dict | None = None,
) -> dict:
    sid = slot["id"]
    port = int(slot["local_port"])
    expected_ip = slot["expected_exit_ip"]
    paths = config.slot_paths(sid, slots_dir)
    others = [x for x in all_slots if x.get("id") != sid]

    issues: list[str] = []
    if port in config.FORBIDDEN_PORTS:
        issues.append(f"端口 {port} 为保留端口")
    if any(int(x.get("local_port", 0)) == port for x in others):
        issues.append(f"端口 {port} 与其他槽位冲突")
    if any(x.get("expected_exit_ip") == expected_ip for x in others):
        issues.append(f"出口 IP {expected_ip} 与其他槽位冲突")
    if require_desktop and not os.path.exists(paths["exe_path"]):
        issues.append(f"缺少桌面端程序 {paths['exe_name']}（请先下载独立桌面模板）")
    d1 = {
        "key": "boundary",
        "title": "1. 防串号边界",
        "ok": len(issues) == 0,
        "status": "ok" if len(issues) == 0 else "err",
        "summary": "隔离边界正常" if not issues else issues[0],
        "detail": "; ".join(issues) if issues else f"程序={paths['exe_name']} | 端口={port} | 绑定IP={expected_ip}",
    }

    port_alive = is_local_port_open(port, timeout=1.2)
    d3 = {
        "key": "traffic",
        "title": "3. 专属代理端口",
        "ok": port_alive,
        "status": "ok" if port_alive else "err",
        "summary": f"127.0.0.1:{port} 在线" if port_alive else f"127.0.0.1:{port} 未监听",
        "detail": f"模式={slot.get('mode')} | 上游={slot.get('upstream_display')}",
    }

    geo_info = get_cached_geo(expected_ip)
    if port_alive:
        probe = probe_exit_ip_via_local_port(port, probe_urls=probe_urls, ssl_context=ssl_context, allow_non_public=allow_non_public)
        got_ip = probe.get("ip")
        ip_match = bool(probe.get("ok")) and (got_ip == expected_ip)
        cnt_48h = 0
        geo_blocked = False
        geo_note = ""
        if ip_match and got_ip:
            cnt_48h = record_exit_history(sid, got_ip, slots_dir)
            if probe_urls == DEFAULT_PROBES:
                fresh_geo = fetch_exit_ip_geo(port, got_ip)
                if fresh_geo.get("ok") or fresh_geo.get("blocked") or not geo_info:
                    geo_info = fresh_geo
                if geo_info and geo_info.get("blocked"):
                    geo_blocked = True
                    geo_note = f"高危受限归属国: {geo_info.get('country')}"
                elif geo_info and geo_info.get("summary"):
                    geo_note = geo_info["summary"]
        geo_unknown_strict = bool(strict_mode and ip_match and not (geo_info and (geo_info.get("ok") or geo_info.get("countryCode"))))
        d4_ok = ip_match and (not geo_blocked) and (not geo_unknown_strict)
        d4 = {
            "key": "ip",
            "title": "4. 实测出口 IP",
            "ok": d4_ok,
            "status": "ok" if d4_ok else "err",
            "summary": f"{got_ip} ({probe.get('ms', 0)} ms)" if d4_ok else (geo_note or ("严格模式拦截：出口归属地核验失败" if geo_unknown_strict else (probe.get("error") or f"不符: {got_ip}"))),
            "detail": f"实测={got_ip} | 绑定={expected_ip} | 48h唯一IP={cnt_48h} | {geo_note or probe.get('error') or '双栈一致'}",
            "ip": got_ip,
            "cnt_48h": cnt_48h,
        }
    else:
        d4 = {"key": "ip", "title": "4. 实测出口 IP", "ok": False, "status": "err", "summary": "代理未监听", "detail": f"请确保 127.0.0.1:{port} 在线", "ip": None}

    os_tz = os_tz_override if os_tz_override is not None else platform_util.get_os_timezone_and_region()
    tz_cmp = platform_util.compare_os_tz_with_exit_geo(os_tz, geo_info)
    exit_blocked = bool(geo_info and geo_info.get("blocked"))
    tz_mismatch = tz_cmp.get("matched") is False
    geo_missing_strict = bool(strict_mode and not (geo_info and (geo_info.get("ok") or geo_info.get("countryCode"))))
    if strict_mode:
        d2_ok = (not exit_blocked) and (not tz_mismatch) and (not geo_missing_strict)
        d2_warn = False
    else:
        d2_ok = not exit_blocked
        d2_warn = tz_mismatch and (not exit_blocked)
    d2 = {
        "key": "tz",
        "title": "2. 地理与时区校验",
        "ok": d2_ok,
        "warn": d2_warn,
        "status": "err" if not d2_ok else ("warn" if d2_warn else "ok"),
        "summary": "严格模式拦截：无法核验出口地区" if geo_missing_strict else (tz_cmp["summary"] if (not tz_mismatch or strict_mode) else f"已注入 TZ={slot.get('tz') or 'US'} (系统时区不同)"),
        "detail": tz_cmp["detail"] + (f" | 建议: {tz_cmp['fix_hint']}" if tz_cmp.get("fix_hint") else ""),
    }

    fw = check_slot_firewall(sid, port, slots_dir)
    fw_strict_ok = fw["ok"] and (True if (platform_util.IS_WINDOWS or not strict_mode) else bool(fw.get("pf_active")))
    d5_ok = fw_strict_ok if require_firewall else True
    d5 = {
        "key": "fw",
        "title": "5. 内核防火墙锁",
        "ok": d5_ok,
        "raw_ok": fw_strict_ok,
        "status": "ok" if fw_strict_ok else ("err" if require_firewall else "warn"),
        "summary": fw["summary"] if fw_strict_ok else (fw["summary"] if not platform_util.IS_MACOS else "严格模式拦截：macOS PF 锚点未激活"),
        "detail": fw["detail"],
    }

    _, healed = heal_slot_settings_env(slot, slots_dir=slots_dir)
    heal_slot_desktop_config(slot, slots_dir=slots_dir, disable_cowork=disable_cowork)
    lock_st = get_lock_state(sid, slots_dir)
    eff_locked = False if ignore_lock_state else bool(lock_st["locked"])
    residue = residue_override if residue_override is not None else env_cleaner.scan_legacy_residue(check_system=strict_mode)
    env_clean = residue["ok"] if strict_mode else residue["clean_files"]
    if strict_mode:
        d6_ok = (not eff_locked) and env_clean
        d6_warn = False
    else:
        d6_ok = not eff_locked
        d6_warn = d6_ok and (not env_clean)
    d6_sum = (
        f"已拉闸: {lock_st['reason']}"
        if eff_locked
        else ("隔离纯净" if env_clean else (f"严格模式拦截: {residue['summary']}" if strict_mode else f"已隔离 (发现 {len(residue['items'])} 处旧残留)"))
    )
    d6 = {
        "key": "env",
        "title": "6. 配置与环境纯净",
        "ok": d6_ok,
        "warn": d6_warn,
        "status": "err" if not d6_ok else ("warn" if d6_warn else "ok"),
        "summary": d6_sum,
        "detail": f"自愈={len(healed)} | 拉闸={lock_st['locked']} | 严格模式={'开' if strict_mode else '关'} | {residue['summary']}",
    }

    dims = [d1, d2, d3, d4, d5, d6]
    passed = sum(1 for d in dims if d["ok"])
    return {"ok": passed == len(dims), "passed": passed, "total": len(dims), "strict_mode": strict_mode, "dims": dims, "lock_state": lock_st, "firewall_locked": fw_strict_ok}


def _has_claude_auth_cookie(cookies_path: str, *, fail_closed_on_lock: bool = False) -> bool:
    """Return True when a Chromium/Electron Cookies SQLite DB contains an actual Anthropic/Claude session cookie
    (ignores Electron's empty ~20KB initial Cookies DB, and fails closed if locked when fail_closed_on_lock=True)."""
    if not os.path.isfile(cookies_path) or os.path.getsize(cookies_path) <= 0:
        return False
    try:
        with open(cookies_path, "rb") as f:
            magic = f.read(16)
    except OSError:
        return bool(fail_closed_on_lock)
    if not magic.startswith(b"SQLite format 3\x00"):
        return False
    import sqlite3
    uri = "file:" + urllib.parse.quote(os.path.abspath(cookies_path).replace("\\", "/"), safe="/:") + "?mode=ro"
    conn = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        cur = conn.execute(
            "SELECT name FROM cookies WHERE "
            "(host_key LIKE '%claude.ai%' OR host_key LIKE '%claude.com%' OR host_key LIKE '%anthropic.com%') "
            "AND (name IN ('sessionKey', 'lastActiveOrg', 'anthropic-session') "
            "OR (lower(name) NOT LIKE '__cf%' AND lower(name) NOT LIKE 'cf_%' AND lower(name) NOT LIKE '_cf%' "
            "AND lower(name) NOT LIKE 'intercom%' AND lower(name) NOT LIKE 'ajs_%' AND lower(name) NOT LIKE 'amp_%' "
            "AND lower(name) NOT LIKE '_ga%' AND lower(name) NOT LIKE '_gid%' AND lower(name) NOT LIKE 'cookie%' "
            "AND lower(name) NOT LIKE 'consent%' AND lower(name) NOT LIKE 'last_visited%')) "
            "LIMIT 1"
        )
        return cur.fetchone() is not None
    except Exception:
        return bool(fail_closed_on_lock)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def detect_slot_logged_in(slot_id: str, slots_dir: str = config.SLOTS_DIR, *, fail_closed_on_lock: bool = False) -> dict:
    paths = config.slot_paths(slot_id, slots_dir)
    sources: list[str] = []
    cookies = os.path.join(paths["user_data_dir"], "Network", "Cookies")
    if _has_claude_auth_cookie(cookies, fail_closed_on_lock=fail_closed_on_lock):
        sources.append("桌面端会话 Cookies")
    for b_rel in (os.path.join("Default", "Network", "Cookies"), os.path.join("Default", "Cookies")):
        bc = os.path.join(paths["browser_data_dir"], b_rel)
        if _has_claude_auth_cookie(bc, fail_closed_on_lock=fail_closed_on_lock):
            sources.append("指纹浏览器会话 Cookies")
            break
    usage_hist = os.path.join(paths["user_data_dir"], "plan-usage-history.json")
    if os.path.isfile(usage_hist) and os.path.getsize(usage_hist) > 20:
        try:
            with open(usage_hist, "r", encoding="utf-8", errors="ignore") as f:
                ud = json.load(f)
            if any(isinstance(s, dict) and s.get("org") for s in (ud.get("samples") or [])):
                sources.append("桌面端组织额度快照")
        except Exception:
            pass
    if os.path.isfile(os.path.join(paths["profile_dir"], ".credentials.json")):
        sources.append("CLI OAuth 凭据")
    if os.path.isfile(os.path.join(paths["profile_dir"], ".claude.json")):
        sources.append("Profile 登录态")
    return {"logged_in": bool(sources), "sources": sources}


def archive_reset_slot(slot_id: str, slots_dir: str = config.SLOTS_DIR) -> dict:
    paths = config.slot_paths(slot_id, slots_dir)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    archive_dir = os.path.join(paths["root"], f"reset-archive-{stamp}")
    os.makedirs(archive_dir, exist_ok=True)
    moved: list[str] = []
    if os.path.isdir(paths["user_data_dir"]):
        _move_with_retry(paths["user_data_dir"], os.path.join(archive_dir, "desktop-data"))
        os.makedirs(paths["user_data_dir"], exist_ok=True)
        ensure_claude_code_blocker_file(paths["user_data_dir"])
        moved.append("desktop-data")
    if os.path.isdir(paths["browser_data_dir"]):
        _move_with_retry(paths["browser_data_dir"], os.path.join(archive_dir, "browser-data"))
        moved.append("browser-data")
    if os.path.isfile(paths["fingerprint_path"]):
        _move_with_retry(paths["fingerprint_path"], os.path.join(archive_dir, os.path.basename(paths["fingerprint_path"])))
        moved.append("browser_fingerprint.json")
    mh_cache = os.path.join(paths["mihomo_dir"], "cache.db")
    if os.path.isfile(mh_cache):
        _move_with_retry(mh_cache, os.path.join(archive_dir, "mihomo-cache.db"))
        moved.append("mihomo/cache.db")
    if os.path.isdir(paths["env_dir"]):
        _move_with_retry(paths["env_dir"], os.path.join(archive_dir, "env"))
        ensure_slot_sandbox_env_files(slot_id, slots_dir)
        moved.append("env")
    if os.path.isfile(paths["quota_cache_path"]):
        _move_with_retry(paths["quota_cache_path"], os.path.join(archive_dir, os.path.basename(paths["quota_cache_path"])))
        moved.append("account_quota_cache.json")
    if os.path.isdir(paths["profile_dir"]):
        keep = {"settings.json", "skills", "claude.md"}
        prof_arch = os.path.join(archive_dir, "profile")
        for entry in os.listdir(paths["profile_dir"]):
            if entry.lower() in keep:
                continue
            os.makedirs(prof_arch, exist_ok=True)
            _move_with_retry(os.path.join(paths["profile_dir"], entry), os.path.join(prof_arch, entry))
            moved.append(f"profile/{entry}")
    append_slot_log(slot_id, f"[Reset] 已归档重置会话、指纹档案与缓存到 {archive_dir}", "WARN", slots_dir)
    return {"archived_to": archive_dir, "moved": moved}
