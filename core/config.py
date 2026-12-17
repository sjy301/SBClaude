"""Generic cross-platform configuration, slot store, and validation for SBClaude."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import threading
import urllib.parse
import uuid

CORE_DIR = os.path.dirname(os.path.abspath(__file__))
IS_FROZEN = bool(getattr(sys, "frozen", False))


def _resolve_bundle_and_data_dirs() -> tuple[str, str]:
    """Resolve read-only BUNDLE_DIR and persistent writable DATA_ROOT for both Lite source & Frozen App."""
    if not IS_FROZEN:
        root = os.path.dirname(CORE_DIR)
        return root, root

    bundle_dir = str(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable))))
    env_override = str(os.environ.get("SBCLAUDE_DATA_DIR") or "").strip()
    if env_override:
        os.makedirs(env_override, exist_ok=True)
        return bundle_dir, os.path.abspath(env_override)

    if sys.platform == "darwin":
        data_root = os.path.expanduser("~/Library/Application Support/SBClaude")
        os.makedirs(data_root, exist_ok=True)
        return bundle_dir, data_root

    # Windows / Linux portable app: prefer folder next to SBClaude.exe if writable, else LOCALAPPDATA
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    probe_file = os.path.join(exe_dir, f".sbclaude-write-probe-{os.getpid()}")
    try:
        with open(probe_file, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(probe_file)
        return bundle_dir, exe_dir
    except OSError:
        fallback = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "SBClaude")
        os.makedirs(fallback, exist_ok=True)
        return bundle_dir, fallback


BUNDLE_DIR, DATA_ROOT = _resolve_bundle_and_data_dirs()
REPO_ROOT = DATA_ROOT
SLOTS_DIR = os.path.join(DATA_ROOT, "slots")
SLOTS_JSON = os.path.join(DATA_ROOT, "slots.json")
IP_POOL_JSON = os.path.join(DATA_ROOT, "ip_pool.json")
SUBSCRIPTIONS_JSON = os.path.join(DATA_ROOT, "subscriptions.json")
PREFS_JSON = os.path.join(DATA_ROOT, "app_prefs.json")
GEO_CACHE_FILE = os.path.join(DATA_ROOT, "ip_geo_cache.json")
UI_DIR = os.path.join(BUNDLE_DIR, "ui")
EXAMPLES_DIR = os.path.join(BUNDLE_DIR, "examples")
DEFAULT_DESKTOP_SOURCE = os.path.join(DATA_ROOT, "desktop-template")
DEFAULT_CLI_SOURCE = os.path.join(DATA_ROOT, "cli-template")
RUNTIME_DIR = os.path.join(DATA_ROOT, "runtime")
ASSETS_DIR = os.path.join(BUNDLE_DIR, "assets")

sys.path.insert(0, CORE_DIR)
import platform_util
import secret_store

BLOCKER_SCRIPT = (
    os.path.join(BUNDLE_DIR, "scripts", "windows", "block-dirty-browser.cmd")
    if platform_util.IS_WINDOWS
    else os.path.join(BUNDLE_DIR, "scripts", "macos", "block-dirty-browser.sh")
)
WIN_FW_SCRIPT = os.path.join(BUNDLE_DIR, "scripts", "windows", "Apply-Firewall-Lock.ps1")
WIN_SHORTCUT_SCRIPT = os.path.join(BUNDLE_DIR, "scripts", "windows", "Create-Shortcuts.ps1")
MAC_PF_SCRIPT = os.path.join(BUNDLE_DIR, "scripts", "macos", "apply_pf_lock.sh")
MAC_APP_SCRIPT = os.path.join(BUNDLE_DIR, "scripts", "macos", "create_app_launchers.sh")

PANEL_HOST = "127.0.0.1"
PANEL_PORT = 18865
DEFAULT_SLOT_PORT_START = 18101

FORBIDDEN_PORTS = frozenset({53, 1053, 5353, PANEL_PORT})
BLOCKED_COUNTRIES = frozenset({"CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"})

SLOT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
IP_POOL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
SLOT_NAME_RE = re.compile(r"^[\w\u4e00-\u9fff .\-()\[\]+/@&]{1,32}$")
_VALID_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
STORE_LOCK = threading.RLock()


def is_public_ipv4(ip: str) -> bool:
    if not isinstance(ip, str):
        return False
    try:
        addr = ipaddress.IPv4Address(ip.strip())
    except ValueError:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if addr in ipaddress.IPv4Network("100.64.0.0/10"):
        return False
    return True


def is_valid_ipv4(ip: str) -> bool:
    try:
        ipaddress.IPv4Address(ip.strip())
        return True
    except ValueError:
        return False


def validate_slot_id(slot_id: str) -> str:
    sid = str(slot_id or "").strip().lower()
    if not SLOT_ID_RE.match(sid):
        raise ValueError("槽位 ID 仅支持 2-24 位小写字母、数字、- 或 _，且须以字母或数字开头")
    return sid


def validate_local_port(port: int) -> int:
    try:
        p = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("本地端口必须是 1024-65535 之间的整数") from exc
    if p < 1024 or p > 65535:
        raise ValueError("本地端口必须在 1024-65535 之间")
    if p in FORBIDDEN_PORTS:
        raise ValueError(f"端口 {p} 为保护台或 DNS 保留端口，请更换其他端口")
    return p


def complement_tcp_port_ranges(allowed_port: int) -> list[str]:
    p = int(allowed_port)
    if p < 1 or p > 65535:
        raise ValueError("端口号超出 1-65535 范围")
    ranges: list[str] = []
    if p > 1:
        ranges.append(f"1-{p - 1}")
    if p < 65535:
        ranges.append(f"{p + 1}-65535")
    return ranges


def parse_upstream_proxy(raw: str, *, allow_hostname: bool = False) -> dict:
    """Parse 4-part (`HOST:PORT:USER:PASS`) or URL (`http://` / `socks5://`) upstream proxy."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > 1024:
        raise ValueError("请输入有效的代理地址")
    text = raw.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError("代理地址包含非法控制字符或换行")

    host_pat = r"([A-Za-z0-9.-]+)" if allow_hostname else r"(\d+\.\d+\.\d+\.\d+)"
    m4 = re.match(rf"^(?:(http|socks5h?)://)?{host_pat}:(\d{{1,5}}):([^:\s]+):(.+)$", text, re.IGNORECASE)
    m_at = None if "://" in text else re.match(rf"^([^:\s/@]+):([^@\s/]+)@{host_pat}:(\d{{1,5}})$", text)
    if m4:
        scheme = "socks5" if (m4.group(1) or "").lower().startswith("socks5") else (m4.group(1) or "http").lower()
        host = m4.group(2)
        port = int(m4.group(3))
        username = m4.group(4)
        password = m4.group(5)
    elif m_at:
        scheme = "http"
        username = m_at.group(1)
        password = m_at.group(2)
        host = m_at.group(3)
        port = int(m_at.group(4))
    else:
        if "://" not in text:
            raise ValueError("请输入 IP:端口:用户名:密码、用户:密码@IP:端口，或 http:// / socks5:// 格式的代理地址")
        parsed = urllib.parse.urlsplit(text)
        scheme = (parsed.scheme or "").lower()
        if scheme == "socks5h":
            scheme = "socks5"
        if scheme not in ("http", "socks5"):
            raise ValueError("仅支持 http://、socks5:// 或 socks5h:// 代理协议")
        host = parsed.hostname or ""
        try:
            port = int(parsed.port or 0)
        except ValueError as exc:
            raise ValueError("代理端口无效") from exc
        username = urllib.parse.unquote(parsed.username or "")
        password = urllib.parse.unquote(parsed.password or "")

    if is_valid_ipv4(host):
        if host != "127.0.0.1" and not is_public_ipv4(host):
            raise ValueError("代理入口仅接受 127.0.0.1 或公网 IPv4 地址")
    elif allow_hostname:
        low_h = host.lower().rstrip(".")
        if not _VALID_HOST_RE.match(low_h) or low_h in ("localhost",) or low_h.endswith((".localhost", ".local", ".internal")):
            raise ValueError("代理主机名无效或指向本地内网域名")
    else:
        raise ValueError("代理入口仅接受数字 IPv4 地址（避免域名解析泄露）")
    if port < 1 or port > 65535:
        raise ValueError("代理端口超出 1-65535 范围")
    if host == "127.0.0.1" and port in FORBIDDEN_PORTS:
        raise ValueError(f"禁止使用保留端口 127.0.0.1:{port}")

    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "display": f"{scheme}://{host}:{port}" + (" (已认证)" if username else ""),
    }


def slot_paths(slot_id: str, slots_dir: str = SLOTS_DIR) -> dict[str, str]:
    sid = validate_slot_id(slot_id)
    root = os.path.join(slots_dir, sid)
    desktop_dir = os.path.join(root, "desktop")
    bin_dir = os.path.join(root, "bin")
    env_dir = os.path.join(root, "env")
    profile_dir = os.path.join(root, "profile")
    if platform_util.IS_WINDOWS:
        exe_name = f"cg-claude-{sid}.exe"
        exe_path = os.path.join(desktop_dir, exe_name)
        cli_exe_name = f"cg-claude-cli-{sid}.exe"
        cli_exe_path = os.path.join(bin_dir, cli_exe_name)
        launch_cli_script = os.path.join(root, "launch-cli.cmd")
    else:
        exe_name = f"cg-claude-{sid}"
        exe_path = os.path.join(desktop_dir, "Claude.app", "Contents", "MacOS", "Claude")
        cli_exe_name = f"cg-claude-cli-{sid}"
        cli_exe_path = os.path.join(bin_dir, cli_exe_name)
        launch_cli_script = os.path.join(root, "launch-cli.sh")
    return {
        "root": root,
        "desktop_dir": desktop_dir,
        "exe_name": exe_name,
        "exe_path": exe_path,
        "bin_dir": bin_dir,
        "cli_exe_name": cli_exe_name,
        "cli_exe_path": cli_exe_path,
        "launch_cli_script": launch_cli_script,
        "user_data_dir": os.path.join(root, "desktop-data"),
        "browser_data_dir": os.path.join(root, "browser-data"),
        "fingerprint_path": os.path.join(root, "browser_fingerprint.json"),
        "browser_cdp_path": os.path.join(root, "browser_cdp.json"),
        "profile_dir": profile_dir,
        "settings_path": os.path.join(profile_dir, "settings.json"),
        "env_dir": env_dir,
        "appdata_dir": os.path.join(env_dir, "appdata"),
        "localappdata_dir": os.path.join(env_dir, "localappdata"),
        "temp_dir": os.path.join(env_dir, "temp"),
        "gitconfig_path": os.path.join(env_dir, "gitconfig"),
        "xdg_cache_dir": os.path.join(env_dir, "xdg-cache"),
        "xdg_data_dir": os.path.join(env_dir, "xdg-data"),
        "xdg_state_dir": os.path.join(env_dir, "xdg-state"),
        "npm_cache_dir": os.path.join(env_dir, "npm-cache"),
        "lock_state_path": os.path.join(root, "lock_state.json"),
        "log_path": os.path.join(root, "shield.log"),
        "history_path": os.path.join(root, "exit_ip_history.json"),
        "proxy_state_path": os.path.join(root, "proxy_state.json"),
        "route_hits_path": os.path.join(root, "route_hits.jsonl"),
        "quota_cache_path": os.path.join(root, "account_quota_cache.json"),
        "mihomo_dir": os.path.join(root, "mihomo"),
        "watchdog_state_path": os.path.join(root, "watchdog_state.json"),
        "stderr_log_path": os.path.join(root, "desktop-stderr.log"),
    }


def load_prefs(path: str = PREFS_JSON) -> dict:
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_prefs(updates: dict, path: str = PREFS_JSON) -> dict:
    with STORE_LOCK:
        cur = load_prefs(path)
        cur.update(updates)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{uuid.uuid4().hex[:6]}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cur, f, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            raise
        return cur


def _preserve_yaml_edges(raw: str) -> str:
    if "\n" not in raw and "\r" not in raw:
        return raw.strip()
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


class SlotStore:
    """Thread-safe atomic JSON store for isolated Claude account slots."""

    def __init__(self, path: str = SLOTS_JSON):
        self.path = path
        self._items: list[dict] = []
        self.reload()

    def reload(self) -> list[dict]:
        with STORE_LOCK:
            if not os.path.exists(self.path):
                self._items = []
                return []
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, list):
                raise ValueError("slots.json 格式损坏")
            self._items = data
            return list(self._items)

    def list_slots(self) -> list[dict]:
        self.reload()
        return [dict(x) for x in self._items]

    def get(self, slot_id: str) -> dict | None:
        sid = validate_slot_id(slot_id)
        for item in self.list_slots():
            if item.get("id") == sid:
                return item
        return None

    def get_default_slot(self, prefs_path: str = PREFS_JSON) -> dict | None:
        slots = self.list_slots()
        if not slots:
            return None
        pref_id = str(load_prefs(prefs_path).get("default_slot_id") or "")
        for s in slots:
            if s["id"] == pref_id:
                return s
        return slots[0]

    def next_free_port(self) -> int:
        used = {int(x.get("local_port", 0)) for x in self.list_slots()} | set(FORBIDDEN_PORTS)
        port = DEFAULT_SLOT_PORT_START
        while port in used and port < 65000:
            port += 1
        return port

    def _commit(self, items: list[dict]) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = f"{self.path}.{uuid.uuid4().hex}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(items, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            self._items = items
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            raise

    def upsert(
        self,
        *,
        slot_id: str,
        name: str,
        mode: str,
        local_port: int,
        expected_exit_ip: str,
        upstream_raw: str = "",
        tz: str = "America/Los_Angeles",
        lang: str = "en-US",
        desktop_source: str = DEFAULT_DESKTOP_SOURCE,
        keep_existing_secret: bool = False,
        account_email: str | None = None,
        expire_at: str | None = None,
        route_style: str = "",
        allow_exit_ip_change: bool = False,
    ) -> dict:
        sid = validate_slot_id(slot_id)
        clean_name = str(name or "").strip()
        if not SLOT_NAME_RE.match(clean_name):
            raise ValueError("槽位名称限 1-32 个中英文、数字、空格或 . - _")

        clean_mode = str(mode or "mihomo").strip().lower()
        if clean_mode not in ("mihomo", "bridge", "external"):
            raise ValueError("代理模式仅支持 mihomo、bridge 或 external")

        port = validate_local_port(local_port)
        exit_ip = str(expected_exit_ip or "").strip()
        if not is_public_ipv4(exit_ip):
            raise ValueError("预期出口 IP 必须是公网 IPv4 地址")

        with STORE_LOCK:
            self.reload()
            current = list(self._items)
            existing = next((x for x in current if x.get("id") == sid), None)
            others = [x for x in current if x.get("id") != sid]

            if any(x.get("name", "").lower() == clean_name.lower() for x in others):
                raise ValueError("槽位名称已存在")
            if any(int(x.get("local_port", 0)) == port for x in others):
                raise ValueError(f"本地端口 {port} 已被其他槽位占用")
            if any(x.get("expected_exit_ip") == exit_ip for x in others):
                raise ValueError(f"出口 IP {exit_ip} 已分配给其他槽位，禁止多号共用同一出口")
            if existing and existing.get("expected_exit_ip") != exit_ip and not allow_exit_ip_change:
                raise ValueError("已创建槽位不允许直接改绑出口 IP（防串号），请新建槽位")

            upstream_enc = ""
            upstream_display = ""
            if clean_mode == "mihomo":
                if upstream_raw.strip():
                    import slot_mihomo
                    cleaned_raw = _preserve_yaml_edges(upstream_raw)
                    _, names = slot_mihomo.normalize_and_extract_proxy_names(cleaned_raw)
                    upstream_enc = secret_store.encrypt_secret(cleaned_raw, key_hint=f"{sid}:mihomo")
                    upstream_display = f"mihomo://{len(names)}节点 ({', '.join(names[:2])}{'...' if len(names) > 2 else ''})"
                elif keep_existing_secret and existing and existing.get("mode") == "mihomo" and existing.get("upstream_enc"):
                    upstream_enc = existing["upstream_enc"]
                    upstream_display = existing.get("upstream_display", "")
                else:
                    raise ValueError("Mihomo 模式必须粘贴至少 1 条节点配置（YAML 或 IP:端口:用户:密码）")
            elif clean_mode == "bridge":
                if upstream_raw.strip():
                    parsed = parse_upstream_proxy(upstream_raw)
                    upstream_enc = secret_store.encrypt_secret(json.dumps(parsed, ensure_ascii=False), key_hint=f"{sid}:bridge")
                    upstream_display = parsed["display"]
                elif keep_existing_secret and existing and existing.get("mode") == "bridge" and existing.get("upstream_enc"):
                    upstream_enc = existing["upstream_enc"]
                    upstream_display = existing.get("upstream_display", "")
                else:
                    raise ValueError("内置转发模式必须填写独立住宅代理地址")
            else:
                upstream_display = f"external://127.0.0.1:{port}"

            raw_email = (existing.get("account_email", "") if existing else "") if account_email is None else account_email
            clean_email = str(raw_email or "").strip()[:120]
            if any(ord(c) < 32 for c in clean_email):
                raise ValueError("账号邮箱备注包含非法字符")
            raw_exp = (existing.get("expire_at", "") if existing else "") if expire_at is None else expire_at
            clean_exp = str(raw_exp or "").strip()[:32]
            if clean_exp and not re.match(r"^\d{4}-\d{2}-\d{2}$", clean_exp):
                raise ValueError("到期日期格式需为 YYYY-MM-DD（例如 2027-06-29）")
            clean_style = str(route_style or (existing.get("route_style", "") if existing else "")).strip().lower()
            if clean_style not in ("", "self_hosted", "chain_relay", "sub_direct", "bridge", "external"):
                clean_style = ""

            record = {
                "id": sid,
                "name": clean_name,
                "mode": clean_mode,
                "route_style": clean_style or ("self_hosted" if clean_mode == "mihomo" else clean_mode),
                "local_port": port,
                "expected_exit_ip": exit_ip,
                "upstream_enc": upstream_enc,
                "upstream_display": upstream_display,
                "tz": str(tz or "America/Los_Angeles").strip() or "America/Los_Angeles",
                "lang": str(lang or "en-US").strip() or "en-US",
                "desktop_source": str(desktop_source or DEFAULT_DESKTOP_SOURCE).strip(),
                "account_email": clean_email,
                "expire_at": clean_exp,
            }
            new_items = [record if x.get("id") == sid else x for x in current] if existing else [*current, record]
            self._commit(new_items)
            return dict(record)

    def decrypt_upstream(self, slot: dict):
        mode = slot.get("mode")
        if mode == "external":
            return None
        enc = slot.get("upstream_enc") or ""
        if not enc:
            raise ValueError("槽位缺少加密的上游代理配置")
        plain = secret_store.decrypt_secret(enc)
        if mode == "mihomo":
            return plain
        if mode == "bridge":
            return json.loads(plain)
        raise ValueError(f"不支持的槽位代理模式: {mode}")

    def replace_slot_route(
        self,
        slot_id: str,
        *,
        mode: str,
        expected_exit_ip: str,
        upstream_raw: str = "",
        tz: str = "",
        lang: str = "",
        expire_at: str = "",
        route_style: str = "",
    ) -> dict:
        """Replace proxy route & exit IP on an UNLOGGED slot only (caller MUST enforce logged_in == False)."""
        existing = self.get(slot_id)
        if not existing:
            raise ValueError(f"未找到槽位: {slot_id}")
        return self.upsert(
            slot_id=existing["id"],
            name=existing["name"],
            mode=mode,
            local_port=int(existing["local_port"]),
            expected_exit_ip=expected_exit_ip,
            upstream_raw=upstream_raw,
            tz=tz or str(existing.get("tz") or "America/Los_Angeles"),
            lang=lang or str(existing.get("lang") or "en-US"),
            desktop_source=str(existing.get("desktop_source") or DEFAULT_DESKTOP_SOURCE),
            keep_existing_secret=False,
            account_email=str(existing.get("account_email") or ""),
            expire_at=expire_at,
            route_style=route_style,
            allow_exit_ip_change=True,
        )

    def remove(self, slot_id: str) -> bool:
        """Remove slot entry from slots.json ONLY (never deletes slot directory on disk)."""
        sid = validate_slot_id(slot_id)
        with STORE_LOCK:
            self.reload()
            new_items = [x for x in self._items if x.get("id") != sid]
            if len(new_items) == len(self._items):
                return False
            self._commit(new_items)
            return True


class IpPoolStore:
    """Thread-safe encrypted store for standby / unassigned static residential IPs (ip_pool.json)."""

    def __init__(self, path: str = IP_POOL_JSON):
        self.path = path
        self._items: list[dict] = []
        self.reload()

    def reload(self) -> list[dict]:
        with STORE_LOCK:
            if not os.path.exists(self.path):
                self._items = []
                return []
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, list):
                raise ValueError("ip_pool.json 格式损坏")
            self._items = data
            return list(self._items)

    def list_items(self) -> list[dict]:
        self.reload()
        return [dict(x) for x in self._items]

    def get(self, item_id: str) -> dict | None:
        iid = str(item_id or "").strip()
        for it in self.list_items():
            if it.get("id") == iid:
                return it
        return None

    def _commit(self, items: list[dict]) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = f"{self.path}.{uuid.uuid4().hex}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(items, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            self._items = items
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            raise

    def upsert(
        self,
        *,
        item_id: str = "",
        label: str,
        mode: str,
        expected_exit_ip: str,
        upstream_raw: str = "",
        expire_at: str = "",
        route_style: str = "self_hosted",
        tz: str = "America/Los_Angeles",
        keep_existing_secret: bool = False,
    ) -> dict:
        iid = str(item_id or "").strip().lower() or f"ip-{uuid.uuid4().hex[:8]}"
        if not IP_POOL_ID_RE.match(iid):
            raise ValueError("备用 IP 条目 ID 仅支持 2-32 位小写字母、数字、- 或 _")
        clean_label = str(label or "").strip()[:48] or f"静态住宅 {expected_exit_ip}"
        clean_mode = str(mode or "mihomo").strip().lower()
        if clean_mode not in ("mihomo", "bridge"):
            raise ValueError("住宅 IP 池模式仅支持 mihomo 或 bridge")
        exit_ip = str(expected_exit_ip or "").strip()
        if not is_public_ipv4(exit_ip):
            raise ValueError("出口 IP 必须是公网 IPv4 地址")
        clean_exp = str(expire_at or "").strip()[:32]
        if clean_exp and not re.match(r"^\d{4}-\d{2}-\d{2}$", clean_exp):
            raise ValueError("到期日期格式需为 YYYY-MM-DD")

        with STORE_LOCK:
            self.reload()
            current = list(self._items)
            existing = next((x for x in current if x.get("id") == iid), None)
            others = [x for x in current if x.get("id") != iid]
            if any(x.get("expected_exit_ip") == exit_ip for x in others):
                raise ValueError(f"备用池中已存在出口 IP {exit_ip}")

            if upstream_raw.strip():
                if clean_mode == "mihomo":
                    import slot_mihomo
                    cleaned_raw = _preserve_yaml_edges(upstream_raw)
                    _, names = slot_mihomo.normalize_and_extract_proxy_names(cleaned_raw)
                    upstream_enc = secret_store.encrypt_secret(cleaned_raw, key_hint=f"pool:{iid}:mihomo")
                    upstream_display = f"mihomo://{len(names)}节点 ({', '.join(names[:2])})"
                else:
                    parsed = parse_upstream_proxy(upstream_raw)
                    upstream_enc = secret_store.encrypt_secret(json.dumps(parsed, ensure_ascii=False), key_hint=f"pool:{iid}:bridge")
                    upstream_display = parsed["display"]
            elif keep_existing_secret and existing and existing.get("upstream_enc"):
                upstream_enc = existing["upstream_enc"]
                upstream_display = existing.get("upstream_display", "")
            else:
                raise ValueError("请粘贴代理配置（YAML 节点或 IP:端口:用户名:密码）")

            rec = {
                "id": iid,
                "label": clean_label,
                "mode": clean_mode,
                "route_style": route_style if route_style in ("self_hosted", "chain_relay", "bridge") else "self_hosted",
                "expected_exit_ip": exit_ip,
                "upstream_enc": upstream_enc,
                "upstream_display": upstream_display,
                "expire_at": clean_exp,
                "tz": str(tz or "America/Los_Angeles").strip() or "America/Los_Angeles",
            }
            new_items = [rec if x.get("id") == iid else x for x in current] if existing else [*current, rec]
            self._commit(new_items)
            return dict(rec)

    def decrypt_upstream_raw(self, item: dict) -> str:
        enc = item.get("upstream_enc") or ""
        if not enc:
            raise ValueError("备用 IP 缺少加密代理配置")
        plain = secret_store.decrypt_secret(enc)
        if item.get("mode") == "bridge":
            d = json.loads(plain)
            auth = f"{d['username']}:{d['password']}@" if d.get("username") else ""
            return f"{d['scheme']}://{auth}{d['host']}:{d['port']}"
        return plain

    def remove(self, item_id: str) -> bool:
        iid = str(item_id or "").strip()
        with STORE_LOCK:
            self.reload()
            new_items = [x for x in self._items if x.get("id") != iid]
            if len(new_items) == len(self._items):
                return False
            self._commit(new_items)
            return True
