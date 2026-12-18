"""Per-slot Claude account metadata, quota reader, route-hit aggregator, and disk scanner.

Pure Python standard library (zero external dependencies):
  - Reads local Claude Desktop `plan-usage-history.json` (`fh` 5h & `sd` 7d usage %)
    and Claude Code CLI `profile/.claude.json` / `.credentials.json` metadata.
  - Optional live OAuth quota refresh tunneled STRICTLY through 127.0.0.1:<slot_port>
    (never leaks host IP).
  - Aggregates live route hits (`google.com -> SLOT-PROXY`, `api.anthropic.com -> CLAUDE-DEDICATED`,
    `downloads.claude.ai -> REJECT`) from Mihomo local telemetry + logs + SlotProxyServer ring buffer.
  - Scans per-slot sandboxes, templates, and safe archive directories for transparent disk inspection.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import ssl
import stat
import sys
import threading
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import platform_util
import slot_guard
import slot_mihomo

_SIZE_CACHE_LOCK = threading.Lock()
_SIZE_CACHE: dict[str, tuple[float, int]] = {}
_SIZE_CACHE_TTL = 25.0

_MIHOMO_LOG_RE = re.compile(
    r'time="(?P<ts>[^"]+)".*?msg="\[(?P<proto>TCP|UDP)\]\s+[^ ]+\s+-->\s+(?P<dst>[^ ]+)\s+match\s+(?P<rule>.+?)\s+using\s+(?P<using>[^"]+)"'
)
_MIHOMO_LOG_ALT_RE = re.compile(
    r'\[(?P<proto>TCP|UDP)\]\s+[^ ]+\s+-->\s+(?P<dst>[^ ]+)\s+match\s+(?P<rule>.+?)\s+using\s+(?P<using>[^\r\n"]+)'
)


def _dir_size_bytes(path: str, *, use_cache: bool = True) -> int:
    if not path or not os.path.exists(path):
        return 0
    if os.path.isfile(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
    norm = os.path.normcase(os.path.abspath(path))
    now = time.monotonic()
    if use_cache:
        with _SIZE_CACHE_LOCK:
            hit = _SIZE_CACHE.get(norm)
            if hit and (now - hit[0]) < _SIZE_CACHE_TTL:
                return hit[1]
    total = 0
    try:
        for root, _, files in os.walk(path):
            for fn in files:
                fp = os.path.join(root, fn)
                try:
                    if not os.path.islink(fp):
                        total += os.path.getsize(fp)
                except OSError:
                    pass
    except OSError:
        pass
    with _SIZE_CACHE_LOCK:
        _SIZE_CACHE[norm] = (now, total)
    return total


def _bytes_to_mb(n: int) -> float:
    return round(float(n or 0) / (1024.0 * 1024.0), 1)


def _read_json_safe(path: str) -> dict | None:
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except Exception:
        return None


def _clamp_pct(val) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num < 0:
        num = 0.0
    if num > 100:
        num = 100.0
    return int(round(num))


def _format_plan_label(sub_type: str, rate_tier: str, billing: str) -> str:
    s = (sub_type or "").strip().lower()
    r = (rate_tier or "").strip().lower()
    b = (billing or "").strip().lower()
    if "max" in s or "max" in r:
        if "20x" in r:
            return "Max 20x"
        if "5x" in r:
            return "Max 5x"
        return "Max"
    if "pro" in s or "pro" in r:
        return "Pro"
    if "team" in s or "team" in b:
        return "Team"
    if "enterprise" in s or "enterprise" in b:
        return "Enterprise"
    if "free" in s:
        return "Free"
    if "stripe" in b or "subscription" in b:
        return "Paid"
    return ""


def _read_desktop_usage_history(user_data_dir: str) -> dict:
    p = os.path.join(user_data_dir, "plan-usage-history.json")
    data = _read_json_safe(p)
    if not data:
        return {}
    samples = data.get("samples")
    if not isinstance(samples, list):
        return {}
    for item in reversed(samples):
        if not isinstance(item, dict):
            continue
        u = item.get("u")
        if isinstance(u, dict) and ("fh" in u or "sd" in u):
            fh = _clamp_pct(u.get("fh"))
            sd = _clamp_pct(u.get("sd"))
            if fh is not None or sd is not None:
                return {
                    "five_hour_pct": fh,
                    "seven_day_pct": sd,
                    "five_hour_resets_at": "",
                    "seven_day_resets_at": "",
                    "updated_ts_ms": int(item.get("t") or 0),
                    "org_id": str(item.get("org") or ""),
                    "source": "desktop_history",
                }
    return {}


def read_slot_account_info(slot: dict, slots_dir: str = config.SLOTS_DIR, *, compute_size: bool = True) -> dict:
    """Read local account identity, plan badge, 5h/weekly quota usage, and sandbox folder breakdown."""
    sid = slot["id"]
    paths = config.slot_paths(sid, slots_dir)

    claude_json = _read_json_safe(os.path.join(paths["profile_dir"], ".claude.json")) or {}
    oauth_acct = claude_json.get("oauthAccount") if isinstance(claude_json.get("oauthAccount"), dict) else {}

    creds_json = _read_json_safe(os.path.join(paths["profile_dir"], ".credentials.json")) or {}
    cli_oauth = creds_json.get("claudeAiOauth") if isinstance(creds_json.get("claudeAiOauth"), dict) else {}

    detected_email = str(oauth_acct.get("emailAddress") or "").strip()
    display_name = str(oauth_acct.get("displayName") or "").strip()
    billing_type = str(oauth_acct.get("billingType") or "").strip()
    sub_type = str(cli_oauth.get("subscriptionType") or "").strip()
    rate_tier = str(cli_oauth.get("rateLimitTier") or "").strip()
    has_oauth_token = bool(str(cli_oauth.get("accessToken") or "").strip())

    email = detected_email or str(slot.get("account_email") or "").strip()
    plan_label = _format_plan_label(sub_type, rate_tier, billing_type)

    desktop_quota = _read_desktop_usage_history(paths["user_data_dir"])
    cached_quota = _read_json_safe(paths["quota_cache_path"]) or {}

    quota: dict = {
        "available": False,
        "five_hour_pct": None,
        "seven_day_pct": None,
        "five_hour_resets_at": "",
        "seven_day_resets_at": "",
        "updated_at": "",
        "source": "none",
    }
    dq_ts = int(desktop_quota.get("updated_ts_ms") or 0)
    cq_ts = int(cached_quota.get("updated_ts_ms") or 0)
    chosen = cached_quota if (cq_ts >= dq_ts and cached_quota.get("source")) else desktop_quota
    if chosen and (chosen.get("five_hour_pct") is not None or chosen.get("seven_day_pct") is not None):
        ts_ms = int(chosen.get("updated_ts_ms") or 0)
        ts_str = time.strftime("%m-%d %H:%M", time.localtime(ts_ms / 1000.0)) if ts_ms > 0 else ""
        quota = {
            "available": True,
            "five_hour_pct": _clamp_pct(chosen.get("five_hour_pct")),
            "seven_day_pct": _clamp_pct(chosen.get("seven_day_pct")),
            "five_hour_resets_at": str(chosen.get("five_hour_resets_at") or ""),
            "seven_day_resets_at": str(chosen.get("seven_day_resets_at") or ""),
            "updated_at": ts_str,
            "source": str(chosen.get("source") or "local"),
        }

    root_dir = paths["root"]
    root_exists = os.path.isdir(root_dir)
    subdirs_spec = [
        ("desktop", "桌面程序副本", paths["desktop_dir"]),
        ("desktop_data", "桌面会话数据", paths["user_data_dir"]),
        ("browser_data", "隔离浏览器数据", paths["browser_data_dir"]),
        ("profile", "CLI 凭据与配置", paths["profile_dir"]),
        ("bin", "CLI 二进制", paths["bin_dir"]),
    ]
    subdirs = []
    for key, label, p in subdirs_spec:
        ex = os.path.isdir(p)
        sz = _dir_size_bytes(p) if (compute_size and ex) else 0
        subdirs.append({"key": key, "label": label, "path": p, "exists": ex, "size_mb": _bytes_to_mb(sz)})

    total_bytes = _dir_size_bytes(root_dir) if (compute_size and root_exists) else 0

    return {
        "email": email,
        "email_detected": bool(detected_email),
        "display_name": display_name,
        "plan_label": plan_label,
        "subscription_type": sub_type,
        "rate_limit_tier": rate_tier,
        "has_oauth_token": has_oauth_token,
        "quota": quota,
        "folder": {
            "root": root_dir,
            "rel": f"slots/{sid}/",
            "exists": root_exists,
            "size_bytes": total_bytes,
            "size_mb": _bytes_to_mb(total_bytes),
            "subdirs": subdirs,
        },
    }


def refresh_slot_quota_live(
    slot: dict,
    slots_dir: str = config.SLOTS_DIR,
    *,
    timeout: float = 10.0,
) -> dict:
    """Refresh 5h/weekly quota strictly through 127.0.0.1:<slot_port> if OAuth token exists, else re-read local history."""
    sid = slot["id"]
    port = int(slot["local_port"])
    paths = config.slot_paths(sid, slots_dir)
    creds = _read_json_safe(os.path.join(paths["profile_dir"], ".credentials.json")) or {}
    cli_oauth = creds.get("claudeAiOauth") if isinstance(creds.get("claudeAiOauth"), dict) else {}
    token = str(cli_oauth.get("accessToken") or "").strip()

    live_err = ""
    lk = slot_guard.get_lock_state(sid, slots_dir)
    if token and lk.get("locked"):
        live_err = f"槽位处于拉闸锁定态（{lk.get('reason') or 'Fail-Closed'}），拒绝在线发送凭据"
    elif token and slot_guard.is_local_port_open(port, timeout=0.5):
        pr = slot_guard.probe_exit_ip_via_local_port(port, timeout=8.0)
        if not pr.get("ok") or pr.get("ip") != slot.get("expected_exit_ip"):
            live_err = f"出口 IP 预检未通过（实测={pr.get('ip') or pr.get('error')}，绑定={slot.get('expected_exit_ip')}），拒绝在线发送凭据"
        else:
            conn: http.client.HTTPSConnection | None = None
            try:
                ctx = ssl.create_default_context()
                conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=ctx)
                conn.set_tunnel("api.anthropic.com", 443)
                conn.request(
                    "GET",
                    "/api/oauth/usage",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "anthropic-beta": "oauth-2025-04-20",
                        "Accept": "application/json",
                        "User-Agent": "claude-code/2.0",
                    },
                )
                resp = conn.getresponse()
                raw = resp.read(65536).decode("utf-8", errors="replace")
                if resp.status == 200:
                    payload = json.loads(raw)
                    fh_obj = payload.get("five_hour") if isinstance(payload.get("five_hour"), dict) else {}
                    sd_obj = payload.get("seven_day") if isinstance(payload.get("seven_day"), dict) else {}
                    cache_rec = {
                        "five_hour_pct": _clamp_pct(fh_obj.get("utilization")),
                        "five_hour_resets_at": str(fh_obj.get("resets_at") or ""),
                        "seven_day_pct": _clamp_pct(sd_obj.get("utilization")),
                        "seven_day_resets_at": str(sd_obj.get("resets_at") or ""),
                        "updated_ts_ms": int(time.time() * 1000),
                        "source": "oauth_live",
                    }
                    os.makedirs(paths["root"], exist_ok=True)
                    tmp = f"{paths['quota_cache_path']}.{uuid.uuid4().hex[:6]}.tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(cache_rec, f, ensure_ascii=False, indent=2)
                    os.replace(tmp, paths["quota_cache_path"])
                    acct = read_slot_account_info(slot, slots_dir)
                    return {"ok": True, "source": "oauth_live", "account": acct, "message": "已通过槽位专属代理实时刷新 Claude 额度 ✅"}
                live_err = f"HTTP {resp.status}"
            except Exception as exc:
                live_err = str(exc)[:120]
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

    acct = read_slot_account_info(slot, slots_dir)
    if acct["quota"]["available"]:
        msg = "已同步桌面端本地额度快照" + (f"（在线 OAuth 跳过：{live_err}）" if live_err else "")
        return {"ok": True, "source": acct["quota"]["source"], "account": acct, "message": msg}
    hint = (
        f"暂未读取到额度数据（{live_err or '请先启动并登录桌面端或 CLI'}）"
    )
    return {"ok": True, "source": "none", "account": acct, "message": hint}


def _parse_dst_host_port(dst: str) -> tuple[str, int]:
    s = str(dst or "").strip()
    if s.startswith("[") and "]:" in s:
        h, p = s.rsplit(":", 1)
        return h.strip("[]"), int(p) if p.isdigit() else 0
    if ":" in s:
        h, p = s.rsplit(":", 1)
        if p.isdigit():
            return h.strip(), int(p)
    return s, 0


def _query_mihomo_live_connections(ctrl_port: int, ctrl_secret: str) -> list[dict]:
    if not ctrl_port or not ctrl_secret:
        return []
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", int(ctrl_port), timeout=1.5)
        conn.request("GET", "/connections", headers={"Authorization": f"Bearer {ctrl_secret}"})
        resp = conn.getresponse()
        if resp.status != 200:
            return []
        data = json.loads(resp.read(524288).decode("utf-8", errors="replace"))
        items = data.get("connections") or []
        out: list[dict] = []
        for c in items:
            if not isinstance(c, dict):
                continue
            meta = c.get("metadata") or {}
            host = str(meta.get("host") or meta.get("destinationIP") or "").strip()
            port = int(meta.get("destinationPort") or 0)
            rule = str(c.get("rule") or "")
            payload = str(c.get("rulePayload") or "")
            rule_disp = f"{rule}({payload})" if payload else rule
            chains = [str(x) for x in (c.get("chains") or []) if str(x).strip()]
            ordered = list(reversed(chains))
            target = " -> ".join(ordered) if ordered else "SLOT-PROXY"
            blocked = any(x.upper() == "REJECT" for x in ordered)
            is_claude = slot_mihomo.is_claude_domain(host) or any("CLAUDE" in x.upper() for x in ordered)
            start_iso = str(c.get("start") or "")
            at_str = start_iso[11:19] if len(start_iso) >= 19 else time.strftime("%H:%M:%S")
            out.append({
                "at": at_str,
                "host": host,
                "port": port,
                "proto": str(meta.get("network") or "tcp").upper(),
                "rule": rule_disp or "MATCH",
                "target": target,
                "blocked": blocked,
                "is_claude": is_claude,
                "active": True,
                "upload": int(c.get("upload") or 0),
                "download": int(c.get("download") or 0),
                "source": "mihomo_live",
            })
        return out
    except Exception:
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _parse_mihomo_log_hits(log_path: str, max_lines: int = 240, max_tail_bytes: int = 131072) -> list[dict]:
    if not os.path.isfile(log_path):
        return []
    try:
        fsize = os.path.getsize(log_path)
        with open(log_path, "rb") as f:
            if fsize > max_tail_bytes:
                f.seek(fsize - max_tail_bytes)
                raw = f.read()
                nl = raw.find(b"\n")
                if nl >= 0:
                    raw = raw[nl + 1 :]
            else:
                raw = f.read()
        lines = raw.decode("utf-8", errors="replace").splitlines()[-max_lines:]
    except OSError:
        return []
    out: list[dict] = []
    for ln in reversed(lines):
        m = _MIHOMO_LOG_RE.search(ln)
        ts = ""
        if m:
            raw_ts = m.group("ts")
            ts = raw_ts[11:19] if len(raw_ts) >= 19 else raw_ts[-8:]
        else:
            m = _MIHOMO_LOG_ALT_RE.search(ln)
            if not m:
                continue
        proto = m.group("proto").upper()
        host, port = _parse_dst_host_port(m.group("dst"))
        rule = m.group("rule").strip()
        using = m.group("using").strip()
        blocked = using.upper().startswith("REJECT")
        is_claude = slot_mihomo.is_claude_domain(host) or ("CLAUDE" in using.upper()) or ("claude" in host.lower()) or ("anthropic" in host.lower())
        out.append({
            "at": ts or "--:--:--",
            "host": host,
            "port": port,
            "proto": proto,
            "rule": rule,
            "target": using,
            "blocked": blocked,
            "is_claude": is_claude,
            "active": False,
            "upload": 0,
            "download": 0,
            "source": "mihomo_log",
        })
    return out


def _read_bridge_route_hits(hits_path: str) -> list[dict]:
    if not os.path.isfile(hits_path):
        return []
    try:
        with open(hits_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return []
    out: list[dict] = []
    for ln in reversed(lines):
        if not ln.strip():
            continue
        try:
            it = json.loads(ln)
            if isinstance(it, dict):
                out.append({
                    "at": str(it.get("at") or "--:--:--"),
                    "host": str(it.get("host") or ""),
                    "port": int(it.get("port") or 0),
                    "proto": "TCP",
                    "rule": str(it.get("rule") or "Bridge"),
                    "target": str(it.get("target") or "SLOT-PROXY"),
                    "blocked": bool(it.get("blocked")),
                    "is_claude": bool(it.get("is_claude")),
                    "active": False,
                    "upload": 0,
                    "download": 0,
                    "source": "bridge",
                })
        except Exception:
            continue
    return out


def get_slot_route_hits(slot: dict, slots_dir: str = config.SLOTS_DIR, limit: int = 80) -> dict:
    """Aggregate live & recent domain route hits (with dedicated Claude section + blocked section)."""
    sid = slot["id"]
    paths = config.slot_paths(sid, slots_dir)
    wd_state = _read_json_safe(paths["watchdog_state_path"]) or {}
    ctrl_port = int(wd_state.get("mihomo_ctrl_port") or 0)
    ctrl_secret = str(wd_state.get("mihomo_ctrl_secret") or "")

    live_hits = _query_mihomo_live_connections(ctrl_port, ctrl_secret) if ctrl_port else []
    log_hits = _parse_mihomo_log_hits(os.path.join(paths["mihomo_dir"], "mihomo.log"))
    bridge_hits = _read_bridge_route_hits(paths["route_hits_path"])

    combined: list[dict] = []
    seen_recent: set[tuple[str, str, int, str]] = set()
    for item in live_hits + log_hits + bridge_hits:
        key = (item["at"], item["host"], item["port"], item["target"])
        if key in seen_recent:
            continue
        seen_recent.add(key)
        combined.append(item)
        if len(combined) >= limit:
            break

    claude_hits = [x for x in combined if x["is_claude"]]
    blocked_hits = [x for x in combined if x["blocked"]]
    return {
        "ok": True,
        "slot_id": sid,
        "mode": slot.get("mode", "mihomo"),
        "telemetry_live": bool(live_hits) or bool(ctrl_port),
        "all_hits": combined,
        "claude_hits": claude_hits[:40],
        "blocked_hits": blocked_hits[:40],
        "counts": {
            "total": len(combined),
            "claude": len(claude_hits),
            "blocked": len(blocked_hits),
            "active_conns": len(live_hits),
        },
    }


_UPGRADE_ROOT_PREFIXES = ("template-archive-", "cli-template-archive-")
_UPGRADE_SLOT_PREFIXES = ("desktop-archive-", "cli-archive-")
_SAFE_ARCHIVE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _read_backup_version(path: str) -> str:
    if not os.path.isdir(path):
        return ""
    for meta_fn in ("template-meta.json", "cli-meta.json", "cli-template-meta.json", "slot-version.json"):
        meta = _read_json_safe(os.path.join(path, meta_fn))
        if meta and meta.get("version"):
            return str(meta["version"]).strip()
    return ""


def _clear_size_cache() -> None:
    with _SIZE_CACHE_LOCK:
        _SIZE_CACHE.clear()


def _classify_archive_entry(name: str, scope: str) -> tuple[str, str, str]:
    if scope == "global":
        if name.startswith("template-archive-"):
            return "upgrade_backup", "desktop_template", "官方桌面端旧母版"
        if name.startswith("cli-template-archive-"):
            return "upgrade_backup", "cli_template", "官方 CLI 旧母版"
        if name.startswith("cleanup-archive-"):
            return "other_archive", "cleanup", "旧残留归档"
        return "other_archive", "other", "历史备份"
    if name.startswith("desktop-archive-"):
        return "upgrade_backup", "slot_desktop", f"槽位 {scope} 旧桌面副本"
    if name.startswith("cli-archive-"):
        return "upgrade_backup", "slot_cli", f"槽位 {scope} 旧 CLI 副本"
    if name.startswith("reset-archive-"):
        return "other_archive", "reset", f"槽位 {scope} 换号重置备份"
    if name.startswith("claude-code-archive-"):
        return "other_archive", "claude_code", f"槽位 {scope} 内置 Code 归档"
    if name.startswith("cowork-disabled-archive-"):
        return "other_archive", "cowork", f"槽位 {scope} Cowork 归档"
    return "other_archive", "other", f"槽位 {scope} 历史归档"


def _validate_upgrade_backup_path(raw_path: str, slots_dir: str, data_root: str) -> tuple[str, str, str]:
    """Strictly validate that `raw_path` is one of the 4 allowed upgrade backup entries.

    Returns `(abs_path, kind, scope)` or raises ValueError. Refuses symlinks, path traversal,
    active runtime directories, and account reset/cleanup archives.
    """
    p = str(raw_path or "").strip()
    if not p or "\x00" in p:
        raise ValueError("无效的旧版备份路径")
    abs_p = os.path.abspath(p)
    if os.path.islink(abs_p) or not os.path.exists(abs_p):
        raise ValueError(f"旧版备份不存在或为非法符号链接: {os.path.basename(abs_p)}")

    name = os.path.basename(abs_p)
    if not _SAFE_ARCHIVE_NAME_RE.match(name):
        raise ValueError(f"备份目录名称非法: {name}")

    parent_real = os.path.normcase(os.path.realpath(os.path.dirname(abs_p)))
    data_real = os.path.normcase(os.path.realpath(os.path.abspath(data_root)))
    slots_real = os.path.normcase(os.path.realpath(os.path.abspath(slots_dir)))

    if parent_real == data_real:
        if name.startswith("template-archive-") and os.path.isdir(abs_p):
            return abs_p, "desktop_template", "global"
        if name.startswith("cli-template-archive-") and os.path.isdir(abs_p):
            return abs_p, "cli_template", "global"
        raise ValueError(f"出于安全红线，禁止删除非升级旧版备份目录: {name}")

    grand_parent_real = os.path.normcase(os.path.realpath(os.path.dirname(os.path.dirname(abs_p))))
    slot_dir_name = os.path.basename(os.path.dirname(abs_p))
    if grand_parent_real == slots_real:
        try:
            sid = config.validate_slot_id(slot_dir_name)
        except ValueError as exc:
            raise ValueError(f"非法槽位目录: {slot_dir_name}") from exc
        if name.startswith("desktop-archive-") and os.path.isdir(abs_p):
            return abs_p, "slot_desktop", sid
        if name.startswith("cli-archive-") and (os.path.isfile(abs_p) or os.path.isdir(abs_p)):
            return abs_p, "slot_cli", sid
        raise ValueError(f"出于安全红线，禁止删除活跃目录或账号归档: {slot_dir_name}/{name}")

    raise ValueError("路径不在允许的 SBClaude 升级旧版备份白名单目录内")


def _force_clear_readonly(path: str) -> None:
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | (stat.S_IEXEC if os.path.isdir(path) else 0))
    except OSError:
        pass
    if platform_util.IS_WINDOWS:
        try:
            import ctypes
            ctypes.windll.kernel32.SetFileAttributesW(path, 0x80)  # FILE_ATTRIBUTE_NORMAL
        except Exception:
            pass


def _remove_backup_entry(abs_path: str) -> None:
    if os.path.isfile(abs_path):
        _force_clear_readonly(abs_path)
        os.remove(abs_path)
        return

    def _on_err(func, p, _exc_info):
        _force_clear_readonly(p)
        func(p)

    shutil.rmtree(abs_path, onerror=_on_err)


def delete_upgrade_backups(
    target_paths: list[str] | None = None,
    *,
    slots_dir: str = config.SLOTS_DIR,
    data_root: str = config.DATA_ROOT,
    delete_all: bool = False,
    slots: list[dict] | None = None,
) -> dict:
    """User-confirmed deletion of ONLY allowlisted Claude upgrade backup folders/files."""
    candidates: list[str] = []
    if delete_all:
        inv = scan_disk_and_archives(slots or [], slots_dir=slots_dir, repo_root=data_root)
        candidates = [it["path"] for it in inv.get("upgrade_backups", [])]
    else:
        for p in (target_paths or []):
            if isinstance(p, str) and p.strip():
                candidates.append(p.strip())
    if not candidates:
        return {"ok": True, "deleted": [], "count": 0, "freed_mb": 0.0}

    validated: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for raw_p in candidates:
        abs_p, kind, scope = _validate_upgrade_backup_path(raw_p, slots_dir, data_root)
        key = os.path.normcase(abs_p)
        if key not in seen:
            seen.add(key)
            validated.append((abs_p, kind, scope))

    deleted: list[dict] = []
    freed_bytes = 0
    for abs_p, kind, scope in validated:
        sz = _dir_size_bytes(abs_p, use_cache=False)
        _remove_backup_entry(abs_p)
        freed_bytes += sz
        deleted.append({"path": abs_p, "name": os.path.basename(abs_p), "kind": kind, "scope": scope, "size_mb": _bytes_to_mb(sz)})
        if scope != "global":
            slot_guard.append_slot_log(scope, f"[Disk] 用户已确认删除升级旧版备份 {os.path.basename(abs_p)} (释放 {_bytes_to_mb(sz)} MB)", "INFO", slots_dir)
    _clear_size_cache()
    return {"ok": True, "deleted": deleted, "count": len(deleted), "freed_mb": _bytes_to_mb(freed_bytes)}


def restore_upgrade_backup(
    backup_path: str,
    *,
    slots_dir: str = config.SLOTS_DIR,
    data_root: str = config.DATA_ROOT,
) -> dict:
    """Roll back an upgraded desktop/CLI template or slot binary to a verified upgrade backup."""
    abs_p, kind, scope = _validate_upgrade_backup_path(backup_path, slots_dir, data_root)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    tag = f"{stamp}-pre-rollback-{uuid.uuid4().hex[:6]}"
    restored_ver = _read_backup_version(abs_p)

    def _swap_target(live_path: str, prev_backup_path: str) -> str:
        archived_cur = ""
        if os.path.exists(live_path):
            slot_guard._move_with_retry(live_path, prev_backup_path)
            archived_cur = prev_backup_path
        try:
            slot_guard._move_with_retry(abs_p, live_path)
        except Exception:
            if archived_cur and os.path.exists(archived_cur) and not os.path.exists(live_path):
                try:
                    slot_guard._move_with_retry(archived_cur, live_path)
                except Exception:
                    pass
            raise
        return archived_cur

    if kind == "desktop_template":
        live = os.path.join(data_root, "desktop-template")
        prev = os.path.join(data_root, f"template-archive-{tag}")
        archived_cur = _swap_target(live, prev)
        _clear_size_cache()
        return {"ok": True, "kind": kind, "scope": "global", "version": restored_ver, "restored_to": live, "archived_current": archived_cur, "needs_firewall_refresh": False}

    if kind == "cli_template":
        live = os.path.join(data_root, "cli-template")
        prev = os.path.join(data_root, f"cli-template-archive-{tag}")
        archived_cur = _swap_target(live, prev)
        _clear_size_cache()
        return {"ok": True, "kind": kind, "scope": "global", "version": restored_ver, "restored_to": live, "archived_current": archived_cur, "needs_firewall_refresh": False}

    import slot_watchdog
    slot_watchdog.stop_slot_processes(scope, slots_dir)
    paths = config.slot_paths(scope, slots_dir)

    if kind == "slot_desktop":
        live = paths["desktop_dir"]
        prev = os.path.join(paths["root"], f"desktop-archive-{tag}")
        archived_cur = _swap_target(live, prev)
        _clear_size_cache()
        slot_guard.append_slot_log(scope, f"[Rollback] 已回滚桌面端至旧版备份 {os.path.basename(abs_p)} (v{restored_ver or 'unknown'})", "WARN", slots_dir)
        return {"ok": True, "kind": kind, "scope": scope, "slot_id": scope, "version": restored_ver, "restored_to": live, "archived_current": archived_cur, "needs_firewall_refresh": platform_util.IS_WINDOWS}

    if kind == "slot_cli":
        live = paths["cli_exe_path"]
        os.makedirs(os.path.dirname(live), exist_ok=True)
        prev = os.path.join(paths["root"], f"cli-archive-{tag}")
        archived_cur = _swap_target(live, prev)
        _clear_size_cache()
        if not platform_util.IS_WINDOWS and os.path.isfile(live):
            os.chmod(live, 0o755)
        slot_guard.append_slot_log(scope, f"[Rollback] 已回滚 CLI 至旧版备份 {os.path.basename(abs_p)}", "WARN", slots_dir)
        return {"ok": True, "kind": kind, "scope": scope, "slot_id": scope, "version": restored_ver, "restored_to": live, "archived_current": archived_cur, "needs_firewall_refresh": platform_util.IS_WINDOWS}

    raise ValueError(f"不支持回滚的备份类型: {kind}")


def scan_disk_and_archives(
    slots: list[dict],
    slots_dir: str = config.SLOTS_DIR,
    repo_root: str = config.DATA_ROOT,
) -> dict:
    """Transparent white-box disk & archive inventory (read-only; NEVER auto-deletes anything)."""
    slot_rows: list[dict] = []
    total_slots_bytes = 0
    archives: list[dict] = []
    upgrade_backups: list[dict] = []
    other_archives: list[dict] = []
    total_archive_bytes = 0
    total_upgrade_backup_bytes = 0

    for s in slots:
        sid = s["id"]
        paths = config.slot_paths(sid, slots_dir)
        root = paths["root"]
        if not os.path.isdir(root):
            slot_rows.append({"slot_id": sid, "name": s["name"], "path": root, "size_mb": 0.0, "exists": False, "breakdown": {}})
            continue
        # Discover per-slot historical archive folders AND cli-archive-* single files so they aren't double-counted
        slot_archive_bytes = 0
        try:
            for nm in sorted(os.listdir(root), reverse=True):
                if "-archive-" not in nm:
                    continue
                full = os.path.join(root, nm)
                is_cli_file = nm.startswith("cli-archive-") and os.path.isfile(full)
                if os.path.isdir(full) or is_cli_file:
                    asz = _dir_size_bytes(full, use_cache=False)
                    slot_archive_bytes += asz
                    total_archive_bytes += asz
                    cat, kind, kind_label = _classify_archive_entry(nm, sid)
                    rec = {
                        "label": f"槽位 {sid} · {nm}",
                        "scope": sid,
                        "path": full,
                        "size_mb": _bytes_to_mb(asz),
                        "category": cat,
                        "kind": kind,
                        "kind_label": kind_label,
                        "version": _read_backup_version(full),
                        "is_file": is_cli_file,
                    }
                    archives.append(rec)
                    if cat == "upgrade_backup":
                        total_upgrade_backup_bytes += asz
                        upgrade_backups.append(rec)
                    else:
                        other_archives.append(rec)
        except OSError:
            pass

        sz = max(0, _dir_size_bytes(root, use_cache=False) - slot_archive_bytes)
        total_slots_bytes += sz
        bd = {
            "desktop_mb": _bytes_to_mb(_dir_size_bytes(paths["desktop_dir"], use_cache=False)),
            "data_mb": _bytes_to_mb(_dir_size_bytes(paths["user_data_dir"], use_cache=False)),
            "browser_mb": _bytes_to_mb(_dir_size_bytes(paths["browser_data_dir"], use_cache=False)),
            "profile_mb": _bytes_to_mb(_dir_size_bytes(paths["profile_dir"], use_cache=False)),
            "bin_mb": _bytes_to_mb(_dir_size_bytes(paths["bin_dir"], use_cache=False)),
        }
        slot_rows.append({"slot_id": sid, "name": s["name"], "path": root, "size_mb": _bytes_to_mb(sz), "exists": True, "breakdown": bd})

    template_rows: list[dict] = []
    total_tpl_bytes = 0
    for key, label, p in (
        ("desktop_template", "官方桌面端共享模板 (desktop-template/)", os.path.join(repo_root, "desktop-template")),
        ("cli_template", "官方 CLI 共享模板 (cli-template/)", os.path.join(repo_root, "cli-template")),
        ("runtime", "隔离代理引擎目录 (runtime/)", os.path.join(repo_root, "runtime")),
    ):
        ex = os.path.isdir(p)
        sz = _dir_size_bytes(p, use_cache=False) if ex else 0
        total_tpl_bytes += sz
        template_rows.append({"key": key, "label": label, "path": p, "exists": ex, "size_mb": _bytes_to_mb(sz)})

    # Discover root-level archive / backup folders
    if os.path.isdir(repo_root):
        try:
            for nm in sorted(os.listdir(repo_root), reverse=True):
                if nm.startswith(("cleanup-archive-", "template-archive-", "cli-template-archive-")) or nm == "backup-shortcuts":
                    full = os.path.join(repo_root, nm)
                    if os.path.isdir(full):
                        asz = _dir_size_bytes(full, use_cache=False)
                        total_archive_bytes += asz
                        cat, kind, kind_label = _classify_archive_entry(nm, "global")
                        rec = {
                            "label": nm,
                            "scope": "global",
                            "path": full,
                            "size_mb": _bytes_to_mb(asz),
                            "category": cat,
                            "kind": kind,
                            "kind_label": kind_label,
                            "version": _read_backup_version(full),
                            "is_file": False,
                        }
                        archives.append(rec)
                        if cat == "upgrade_backup":
                            total_upgrade_backup_bytes += asz
                            upgrade_backups.append(rec)
                        else:
                            other_archives.append(rec)
        except OSError:
            pass

    grand_bytes = total_slots_bytes + total_tpl_bytes + total_archive_bytes
    return {
        "ok": True,
        "total_mb": _bytes_to_mb(grand_bytes),
        "slots_mb": _bytes_to_mb(total_slots_bytes),
        "templates_mb": _bytes_to_mb(total_tpl_bytes),
        "archives_mb": _bytes_to_mb(total_archive_bytes),
        "upgrade_backups_mb": _bytes_to_mb(total_upgrade_backup_bytes),
        "other_archives_mb": _bytes_to_mb(max(0, total_archive_bytes - total_upgrade_backup_bytes)),
        "slots": slot_rows,
        "templates": template_rows,
        "archives": archives,
        "upgrade_backups": upgrade_backups,
        "other_archives": other_archives,
    }
