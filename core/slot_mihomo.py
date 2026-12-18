"""Cross-platform isolated lightweight Mihomo engine (zero TUN, zero Named Pipe).

Supports VLESS-Reality, Hysteria2, Trojan, VMess, SS, dialer-proxy chains, and
single-line IP:PORT:USER:PASS / socks5:// shorthand on both Windows and macOS.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import platform_util

MIHOMO_BIN_NAME = "cg-mihomo.exe" if platform_util.IS_WINDOWS else "cg-mihomo"
CG_MIHOMO_EXE = os.path.join(config.RUNTIME_DIR, MIHOMO_BIN_NAME)

FORBIDDEN_YAML_PATTERNS = (
    re.compile(r"^\s*tun\s*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*external-controller", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*listeners\s*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*mixed-port\s*:", re.IGNORECASE | re.MULTILINE),
)


def find_source_mihomo() -> str:
    """Locate an existing Clash Verge / Mihomo Party / Clash Nyanpasu / Mihomo binary on Windows or macOS."""
    candidates: list[str] = [os.path.join(config.BUNDLE_DIR, "runtime", MIHOMO_BIN_NAME)]
    if platform_util.IS_WINDOWS:
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        lad = os.environ.get("LOCALAPPDATA", "")
        candidates.extend([
            os.path.join(pf, "Clash Verge", "verge-mihomo.exe"),
            os.path.join(pf, "Clash Verge", "verge-mihomo-alpha.exe"),
            os.path.join(lad, "Programs", "Clash Verge", "verge-mihomo.exe"),
            os.path.join(lad, "Programs", "Clash Verge", "verge-mihomo-alpha.exe"),
            os.path.join(pf, "Mihomo Party", "resources", "sidecar", "mihomo.exe"),
            os.path.join(pf, "Mihomo Party", "resources", "sidecar", "mihomo-alpha.exe"),
            os.path.join(lad, "Programs", "Mihomo Party", "resources", "sidecar", "mihomo.exe"),
            os.path.join(pf, "Clash Party", "resources", "sidecar", "mihomo.exe"),
            os.path.join(lad, "Programs", "Clash Party", "resources", "sidecar", "mihomo.exe"),
            os.path.join(pf, "Clash Nyanpasu", "resources", "sidecar", "mihomo.exe"),
            os.path.join(lad, "Programs", "Clash Nyanpasu", "resources", "sidecar", "mihomo.exe"),
            shutil.which("mihomo") or "",
            shutil.which("verge-mihomo") or "",
        ])
    elif platform_util.IS_MACOS:
        candidates.extend([
            "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
            "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha",
            "/Applications/Mihomo Party.app/Contents/Resources/sidecar/mihomo",
            "/Applications/Mihomo Party.app/Contents/Resources/sidecar/mihomo-alpha",
            "/Applications/Clash Party.app/Contents/Resources/sidecar/mihomo",
            "/Applications/Clash Nyanpasu.app/Contents/Resources/sidecar/mihomo",
            "/opt/homebrew/bin/mihomo",
            "/usr/local/bin/mihomo",
            shutil.which("mihomo") or "",
        ])
    else:
        candidates.append(shutil.which("mihomo") or "")

    for p in candidates:
        if p and os.path.isfile(p):
            return p
    return ""


def ensure_cg_mihomo_exe(source_path: str = "") -> str:
    if os.path.isfile(CG_MIHOMO_EXE):
        return CG_MIHOMO_EXE
    src = source_path or find_source_mihomo()
    if not src or not os.path.isfile(src):
        raise FileNotFoundError(
            "未检测到 Mihomo 内核。请安装 Clash Verge / mihomo，或将 mihomo 二进制放入 runtime/ 目录，"
            "或直接切换为「内置直连转发器 (bridge)」模式（无需额外内核）。"
        )
    os.makedirs(config.RUNTIME_DIR, exist_ok=True)
    shutil.copy2(src, CG_MIHOMO_EXE)
    if not platform_util.IS_WINDOWS:
        os.chmod(CG_MIHOMO_EXE, 0o755)
    return CG_MIHOMO_EXE


def parse_inline_yaml_mapping(line: str) -> dict[str, str]:
    """Parse top-level scalar key:value pairs from a Clash inline flow mapping `- { ... }`."""
    s = str(line or "").strip()
    if s.startswith("-"):
        s = s[1:].lstrip()
    if not s.startswith("{"):
        return {}
    depth = 0
    in_quote: str | None = None
    escaped = False
    prev_non_ws = ""
    end_idx = -1
    for i, ch in enumerate(s):
        if in_quote:
            if in_quote == '"' and not escaped and ch == "\\":
                escaped = True
                continue
            if not escaped and ch == in_quote:
                if in_quote == "'" and i + 1 < len(s) and s[i + 1] == "'":
                    escaped = True
                    continue
                in_quote = None
                prev_non_ws = ch
            escaped = False
            continue
        if ch in ('"', "'") and prev_non_ws in ("", "{", ",", ":", "["):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end_idx = i
                break
        if not ch.isspace():
            prev_non_ws = ch
    if end_idx <= 0:
        return {}
    inner = s[1:end_idx]

    parts: list[str] = []
    buf: list[str] = []
    b_depth = 0
    sq_depth = 0
    in_quote = None
    escaped = False
    prev_non_ws = ""
    for i, ch in enumerate(inner):
        if in_quote:
            buf.append(ch)
            if in_quote == '"' and not escaped and ch == "\\":
                escaped = True
                continue
            if not escaped and ch == in_quote:
                if in_quote == "'" and i + 1 < len(inner) and inner[i + 1] == "'":
                    escaped = True
                    continue
                in_quote = None
                prev_non_ws = ch
            escaped = False
            continue
        if ch in ('"', "'") and prev_non_ws in ("", "{", ",", ":", "["):
            in_quote = ch
            buf.append(ch)
        elif ch == "{":
            b_depth += 1
            buf.append(ch)
        elif ch == "}":
            b_depth = max(0, b_depth - 1)
            buf.append(ch)
        elif ch == "[":
            sq_depth += 1
            buf.append(ch)
        elif ch == "]":
            sq_depth = max(0, sq_depth - 1)
            buf.append(ch)
        elif ch == "," and b_depth == 0 and sq_depth == 0:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        if not ch.isspace():
            prev_non_ws = ch
    if buf:
        parts.append("".join(buf))

    def _unquote(v: str) -> str:
        t = v.strip()
        if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
            try:
                dec = json.loads(t)
                if isinstance(dec, str):
                    return dec
            except Exception:
                pass
            return t[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        if len(t) >= 2 and t[0] == "'" and t[-1] == "'":
            return t[1:-1].replace("''", "'")
        return t

    out: dict[str, str] = {}
    for item in parts:
        q: str | None = None
        esc = False
        p_nw = ""
        colon = -1
        for i, ch in enumerate(item):
            if q:
                if q == '"' and not esc and ch == "\\":
                    esc = True
                    continue
                if not esc and ch == q:
                    if q == "'" and i + 1 < len(item) and item[i + 1] == "'":
                        esc = True
                        continue
                    q = None
                    p_nw = ch
                esc = False
                continue
            if ch in ('"', "'") and p_nw == "":
                q = ch
            elif ch == ":":
                colon = i
                break
            if not ch.isspace():
                p_nw = ch
        if colon <= 0:
            continue
        k = _unquote(item[:colon]).strip().lower()
        v = _unquote(item[colon + 1 :]).strip()
        if k:
            out[k] = v
    return out


def _unquote_yaml_scalar(raw: str) -> str:
    t = str(raw or "").strip()
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        try:
            dec = json.loads(t)
            if isinstance(dec, str):
                return dec
        except Exception:
            pass
        return t[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(t) >= 2 and t[0] == "'" and t[-1] == "'":
        return t[1:-1].replace("''", "'")
    return t


_FORBIDDEN_NODE_V4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)


def _validate_node_type_and_server(ptype: str, server: str, *, allow_loopback: bool = False) -> None:
    pt = str(ptype or "").strip().lower()
    if pt == "direct":
        raise ValueError("节点配置禁止使用 type: direct（严禁裸连直出）")
    srv = str(server or "").strip().lower().strip("[]").rstrip(".")
    if not srv or allow_loopback:
        return
    if srv == "localhost" or srv.endswith((".localhost", ".local")):
        raise ValueError(f"节点服务器地址禁止指向本机/局域网 ({srv})")
    try:
        ip = ipaddress.ip_address(srv)
    except ValueError:
        return
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in net for net in _FORBIDDEN_NODE_V4_NETS):
            raise ValueError(f"节点服务器地址禁止指向私网/回环/CGNAT IP ({srv})")
    else:
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified:
            raise ValueError(f"节点服务器地址禁止指向本地 IPv6 ({srv})")


def normalize_and_extract_proxy_names(raw_yaml: str, *, allow_loopback: bool = False) -> tuple[str, list[str]]:
    if not isinstance(raw_yaml, str) or not raw_yaml.strip():
        raise ValueError("请粘贴至少 1 条节点配置（Clash YAML、单行协议链接或 IP:端口:用户名:密码）")
    if len(raw_yaml) > 32768 or "\x00" in raw_yaml:
        raise ValueError("节点配置过大或包含非法字符")

    norm_nl = raw_yaml.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = norm_nl.split("\n")
    while raw_lines and not raw_lines[0].strip():
        raw_lines.pop(0)
    while raw_lines and not raw_lines[-1].strip():
        raw_lines.pop()
    text = "\n".join(raw_lines)
    for pat in FORBIDDEN_YAML_PATTERNS:
        if pat.search(text):
            raise ValueError("节点配置包含禁止项（不允许包含 tun / external-controller / listeners / mixed-port）")

    # Auto-convert single-line share URI (vless/vmess/trojan/ss/hy2/tuic) OR shorthand `HOST:PORT:USER:PASS` / `http://` / `socks5://`
    if "\n" not in text and not text.lstrip().startswith("-") and not re.match(r"^\s*(?:proxies|proxy)\s*:", text, re.IGNORECASE):
        t_one = text.strip()
        if "://" in t_one:
            scheme = t_one.split("://", 1)[0].strip().lower()
            if scheme in ("vmess", "vless", "trojan", "ss", "hysteria2", "hy2", "tuic"):
                import subscription_store
                uri_dict = subscription_store._parse_single_proxy_uri(t_one)
                if not uri_dict:
                    raise ValueError(f"无法解析 {scheme} 节点分享链接，请检查链接是否完整有效")
                _validate_node_type_and_server(uri_dict.get("type", ""), uri_dict.get("server", ""), allow_loopback=allow_loopback)
                return "  - " + json.dumps(uri_dict, ensure_ascii=False), [uri_dict["name"]]
        parsed = config.parse_upstream_proxy(t_one, allow_hostname=True)
        _validate_node_type_and_server(parsed.get("scheme", ""), parsed.get("host", ""), allow_loopback=allow_loopback)

        def _yq(val: str) -> str:
            return json.dumps(str(val), ensure_ascii=False)

        fields = [
            f"name: {_yq('Slot-Node')}",
            f"type: {parsed['scheme']}",
            f"server: {parsed['host']}",
            f"port: {parsed['port']}",
        ]
        if parsed.get("username"):
            fields.append(f"username: {_yq(parsed['username'])}")
            fields.append(f"password: {_yq(parsed['password'])}")
        if parsed["scheme"] == "socks5":
            fields.append("udp: false")
        return "  - {" + ", ".join(fields) + "}", ["Slot-Node"]

    lines = text.split("\n")
    # Skip leading comment lines before checking optional `proxies:` header
    first_non_comment = next((i for i, l in enumerate(lines) if l.strip() and not l.strip().startswith("#")), -1)
    if first_non_comment >= 0 and re.match(r"^\s*(?:proxies|proxy)\s*:\s*(?:#.*)?$", lines[first_non_comment], re.IGNORECASE):
        lines = lines[first_non_comment + 1 :]
    trimmed_lines: list[str] = []
    for ln in lines:
        if re.match(r"^(?:proxy-groups|rules|rule-providers|proxy-providers)\s*:", ln, re.IGNORECASE):
            break
        trimmed_lines.append(ln)
    lines = trimmed_lines
    non_empty = [ln for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    if not non_empty:
        raise ValueError("节点配置中未找到有效节点条目")

    dash_indents = [len(ln) - len(ln.lstrip(" ")) for ln in non_empty if ln.lstrip(" ").startswith("-")]
    if not dash_indents:
        raise ValueError("YAML 节点列表须以 `- ` 开头（例如 `- {name: US-Home, type: hysteria2, ...}`）")
    base_indent = min(dash_indents)

    reindented: list[str] = []
    chunks: list[list[str]] = []
    cur_ch: list[str] = []
    for ln in lines:
        if not ln.strip() or ln.strip().startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        stripped = ln[base_indent:] if len(ln) >= base_indent and ln[:base_indent].strip() == "" else ln.lstrip(" ")
        reindented.append("  " + stripped)
        if ind == base_indent and ln.lstrip(" ").startswith("-"):
            if cur_ch:
                chunks.append(cur_ch)
            cur_ch = [stripped]
        elif cur_ch:
            cur_ch.append(stripped)
    if cur_ch:
        chunks.append(cur_ch)

    names: list[str] = []
    relay_hops: set[str] = set()
    _re_block_name = re.compile(r"^\s{0,4}(?:-\s+)?[\"']?name[\"']?\s*:\s*(\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|.+?)(?:\s+#.*)?$")
    _re_block_type = re.compile(r"^\s{0,4}(?:-\s+)?[\"']?type[\"']?\s*:\s*(\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|.+?)(?:\s+#.*)?$")
    _re_block_srv = re.compile(r"^\s{0,4}(?:-\s+)?[\"']?server[\"']?\s*:\s*(\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|.+?)(?:\s+#.*)?$")
    _re_block_dp = re.compile(r"^\s{0,4}(?:-\s+)?[\"']?dialer-proxy[\"']?\s*:\s*(\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|.+?)(?:\s+#.*)?$")
    for ch in chunks:
        first = ch[0].strip()
        if first.startswith("-") and first[1:].lstrip().startswith("{"):
            imap = parse_inline_yaml_mapping(" ".join(x.strip() for x in ch))
            if imap:
                _validate_node_type_and_server(imap.get("type", ""), imap.get("server", ""), allow_loopback=allow_loopback)
                hop = imap.get("dialer-proxy", "").strip()
                if hop:
                    relay_hops.add(hop)
                nm = imap.get("name", "").strip()
                if nm and nm not in names:
                    names.append(nm)
                continue
        blk_type = blk_srv = ""
        for ln_c in ch:
            m_dp = _re_block_dp.match(ln_c)
            if m_dp:
                hop = _unquote_yaml_scalar(m_dp.group(1))
                if hop:
                    relay_hops.add(hop)
            m_tp = _re_block_type.match(ln_c)
            if m_tp and not blk_type:
                blk_type = _unquote_yaml_scalar(m_tp.group(1))
            m_sv = _re_block_srv.match(ln_c)
            if m_sv and not blk_srv:
                blk_srv = _unquote_yaml_scalar(m_sv.group(1))
            m_nm = _re_block_name.match(ln_c)
            if m_nm:
                nm = _unquote_yaml_scalar(m_nm.group(1))
                if nm and nm not in names:
                    names.append(nm)
        _validate_node_type_and_server(blk_type, blk_srv, allow_loopback=allow_loopback)

    if not names:
        raise ValueError("未能从节点 YAML 解析出 name 字段")
    landing = [n for n in names if n not in relay_hops] or names
    return "\n".join(reindented), landing


# Built-in Anthropic / Claude 2026 domain suffixes & IPv4 CIDRs for explicit route-hit classification & anti-leak guards
CLAUDE_CORE_SUFFIXES = (
    "claude.ai", "anthropic.com", "claude-staging.ai", "claude.com", "clau.de",
    "claudeusercontent.com", "ant.dev", "anthropic.dev", "anthropic.team", "antspace.dev",
    "claude.app", "claude.dev", "claude.new", "claude.site", "claudemcpclient.com",
    "claudemcpcontent.com", "claudestudio.com", "claudepages.dev", "claudeacademy.com",
    "chatbotclaude.com", "statsigapi.net", "statsig.com", "sentry.io", "datadoghq.com",
    "us5.datadoghq.com", "browser-intake-us5-datadoghq.com", "api.interface.feedback",
    "segment.io", "segment.com", "withpersona.com", "yoti.com",
    "siftscience.com", "usefathom.com", "challenges.cloudflare.com", "hcaptcha.com",
    "stripe.com", "stripe.network", "stripecdn.com",
    "intercom.io", "intercomcdn.com", "intercomassets.com", "intercom-messenger.com",
    "anthropic.auth0.com", "servd-anthropic-website.b-cdn.net", "anthropic-com.ghost.io",
)
ANTHROPIC_IPV4_CIDRS = (
    "160.79.104.0/21",
    "153.61.224.0/22",
    "153.61.208.0/20",
    "34.50.145.103/32",
)
WEBRTC_STUN_PORTS = (3478, 3479, 5349, 19302, 19305)
DOMESTIC_DOH_SUFFIXES = ("dns.alidns.com", "doh.pub", "doh.360.cn", "dns.pub")


def is_claude_domain(host: str) -> bool:
    h = str(host or "").strip().lower().rstrip(".")
    if not h:
        return False
    return any(h == s or h.endswith("." + s) for s in CLAUDE_CORE_SUFFIXES)


def build_mihomo_config_yaml(
    local_port: int,
    proxies_yaml: str,
    *,
    allow_downloads_claude: bool = False,
    ctrl_port: int = 0,
    ctrl_secret: str = "",
    allow_loopback: bool = False,
) -> tuple[str, list[str]]:
    port = config.validate_local_port(local_port)
    proxies_block, names = normalize_and_extract_proxy_names(proxies_yaml, allow_loopback=allow_loopback)
    quoted_names = "\n".join(f"      - {json.dumps(n, ensure_ascii=False)}" for n in names)
    dl_rule = "" if allow_downloads_claude else "  - DOMAIN-SUFFIX,downloads.claude.ai,REJECT\n"
    ctrl_block = (
        f'external-controller: 127.0.0.1:{int(ctrl_port)}\nsecret: "{ctrl_secret}"\n'
        if (ctrl_port and ctrl_secret)
        else ""
    )
    stun_rules = "".join(f"  - AND,((NETWORK,UDP),(DST-PORT,{p})),REJECT\n" for p in WEBRTC_STUN_PORTS)
    doh_rules = "".join(f"  - DOMAIN-SUFFIX,{d},REJECT\n" for d in DOMESTIC_DOH_SUFFIXES)
    cidr_udp_rules = "".join(f"  - AND,((NETWORK,UDP),(IP-CIDR,{c},no-resolve)),REJECT\n" for c in ANTHROPIC_IPV4_CIDRS)
    cidr_route_rules = "".join(f"  - IP-CIDR,{c},CLAUDE-DEDICATED,no-resolve\n" for c in ANTHROPIC_IPV4_CIDRS)
    claude_domain_rules = "".join(f"  - DOMAIN-SUFFIX,{d},CLAUDE-DEDICATED\n" for d in CLAUDE_CORE_SUFFIXES)

    # Single-node slots use `select` to avoid health-check cold-start deadlocks with `#SLOT-PROXY` DoH
    if len(names) == 1:
        groups_block = f"""  - name: CLAUDE-DEDICATED
    type: select
    disable-udp: true
    proxies:
{quoted_names}
  - name: SLOT-PROXY
    type: select
    disable-udp: true
    proxies:
{quoted_names}"""
    else:
        groups_block = f"""  - name: CLAUDE-DEDICATED
    type: fallback
    url: https://cp.cloudflare.com/generate_204
    interval: 15
    lazy: false
    disable-udp: true
    proxies:
{quoted_names}
  - name: SLOT-PROXY
    type: fallback
    url: https://cp.cloudflare.com/generate_204
    interval: 15
    lazy: false
    disable-udp: true
    proxies:
{quoted_names}"""

    yaml_text = f"""# Auto-generated by SBClaude (isolated, zero-TUN, built-in Claude protection rules)
port: {port}
bind-address: 127.0.0.1
allow-lan: false
mode: rule
log-level: info
ipv6: false
unified-delay: true
tcp-concurrent: true
{ctrl_block}tun:
  enable: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: normal
  default-nameserver:
    - 223.5.5.5
    - 1.12.12.12
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  nameserver:
    - https://1.1.1.1/dns-query#SLOT-PROXY
    - https://8.8.8.8/dns-query#SLOT-PROXY

proxies:
{proxies_block}

proxy-groups:
{groups_block}

rules:
{dl_rule}{doh_rules}  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
{stun_rules}{cidr_udp_rules}  - NETWORK,UDP,REJECT
  - IP-CIDR6,2607:6bc0::/48,REJECT,no-resolve
  - IP-CIDR,127.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,10.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,100.64.0.0/10,REJECT,no-resolve
  - IP-CIDR,172.16.0.0/12,REJECT,no-resolve
  - IP-CIDR,192.168.0.0/16,REJECT,no-resolve
  - IP-CIDR,169.254.0.0/16,REJECT,no-resolve
  - IP-CIDR6,::/0,REJECT,no-resolve
{cidr_route_rules}{claude_domain_rules}  - MATCH,SLOT-PROXY
"""
    return yaml_text, names


def pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        p = int(s.getsockname()[1])
        return pick_ephemeral_port() if p in config.FORBIDDEN_PORTS else p


def test_mihomo_config_syntax(config_path: str, home_dir: str, mihomo_exe: str = "") -> tuple[bool, str]:
    exe = mihomo_exe or ensure_cg_mihomo_exe()
    res = platform_util.run_quiet([exe, "-t", "-d", home_dir, "-f", config_path], timeout=10)
    return res.returncode == 0, (res.stdout + "\n" + res.stderr).strip()


class ManagedMihomoProcess:
    def __init__(
        self,
        local_port: int,
        proxies_yaml: str,
        work_dir: str,
        mihomo_exe: str = "",
        *,
        allow_downloads_claude: bool = False,
        enable_local_telemetry: bool = False,
    ):
        self.local_port = int(local_port)
        self.proxies_yaml = proxies_yaml
        self.work_dir = work_dir
        self.allow_downloads_claude = bool(allow_downloads_claude)
        self.enable_local_telemetry = bool(enable_local_telemetry)
        self.ctrl_port = pick_ephemeral_port() if enable_local_telemetry else 0
        self.ctrl_secret = secrets.token_hex(16) if enable_local_telemetry else ""
        self.config_path = os.path.join(work_dir, "runtime-config.yaml")
        self.log_path = os.path.join(work_dir, "mihomo.log")
        self.mihomo_exe = mihomo_exe or ensure_cg_mihomo_exe()
        self.proc: subprocess.Popen | None = None
        self._log_fp = None
        self.proxy_names: list[str] = []

    def start(self, wait_timeout: float = 8.0) -> None:
        os.makedirs(self.work_dir, exist_ok=True)
        yaml_text, names = build_mihomo_config_yaml(
            self.local_port,
            self.proxies_yaml,
            allow_downloads_claude=self.allow_downloads_claude,
            ctrl_port=self.ctrl_port,
            ctrl_secret=self.ctrl_secret,
        )
        self.proxy_names = names
        with open(self.config_path, "w", encoding="utf-8") as f:
            f.write(yaml_text)
        if not platform_util.IS_WINDOWS:
            try:
                os.chmod(self.config_path, 0o600)
            except OSError:
                pass

        ok, msg = test_mihomo_config_syntax(self.config_path, self.work_dir, self.mihomo_exe)
        if not ok:
            self._wipe_runtime_config()
            safe_msg = re.sub(
                r"(?i)(\b(?:password|passwd|secret|uuid|username|token|obfs-password|public-key|short-id)\b\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,}\]]+)",
                r"\1[REDACTED]",
                str(msg or ""),
            )
            safe_msg = re.sub(r"://[^/\s:@]+:[^/\s@]+@", "://[REDACTED]@", safe_msg)
            raise ValueError(f"Mihomo 节点配置校验失败: {safe_msg[:240]}")

        self._log_fp = open(self.log_path, "wb")
        kwargs: dict = {"cwd": self.work_dir, "stdout": self._log_fp, "stderr": subprocess.STDOUT}
        if platform_util.IS_WINDOWS:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            kwargs["startupinfo"] = si
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        self.proc = subprocess.Popen([self.mihomo_exe, "-d", self.work_dir, "-f", self.config_path], **kwargs)

        deadline = time.monotonic() + wait_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self.stop()
                raise RuntimeError("独立 Mihomo 启动后立即退出，请检查节点配置")
            try:
                with socket.create_connection(("127.0.0.1", self.local_port), timeout=0.3):
                    # Mihomo holds parsed config in memory once listening; wipe plaintext secrets from disk immediately
                    self._wipe_runtime_config()
                    return
            except OSError:
                time.sleep(0.15)
        self.stop()
        raise TimeoutError(f"独立 Mihomo 未能在 {wait_timeout}s 内监听 127.0.0.1:{self.local_port}")

    def _wipe_runtime_config(self) -> None:
        try:
            with open(self.config_path, "w", encoding="utf-8") as f:
                f.write("# SBClaude Mihomo stopped (credentials wiped)\n")
        except OSError:
            pass

    def stop(self) -> None:
        if self.proc is not None:
            try:
                if self.proc.poll() is None:
                    platform_util.kill_pid_tree(self.proc.pid)
                self.proc.wait(timeout=3.0)
            except Exception:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
                except Exception:
                    pass
            self.proc = None
        if self._log_fp is not None:
            try:
                self._log_fp.close()
            except OSError:
                pass
            self._log_fp = None
        self._wipe_runtime_config()
