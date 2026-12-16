"""Cross-platform isolated lightweight Mihomo engine (zero TUN, zero Named Pipe).

Supports VLESS-Reality, Hysteria2, Trojan, VMess, SS, dialer-proxy chains, and
single-line IP:PORT:USER:PASS / socks5:// shorthand on both Windows and macOS.
"""

from __future__ import annotations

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
    """Locate an existing Clash Verge / Mihomo binary on Windows or macOS."""
    candidates: list[str] = []
    if platform_util.IS_WINDOWS:
        candidates.extend([
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Clash Verge", "verge-mihomo.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Clash Verge", "verge-mihomo.exe"),
            shutil.which("mihomo") or "",
            shutil.which("verge-mihomo") or "",
        ])
    elif platform_util.IS_MACOS:
        candidates.extend([
            "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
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


def normalize_and_extract_proxy_names(raw_yaml: str) -> tuple[str, list[str]]:
    if not isinstance(raw_yaml, str) or not raw_yaml.strip():
        raise ValueError("请粘贴至少 1 条节点配置（Clash YAML 或单行 IP:端口:用户名:密码）")
    if len(raw_yaml) > 32768 or "\x00" in raw_yaml:
        raise ValueError("节点配置过大或包含非法字符")

    norm_nl = raw_yaml.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = norm_nl.split("\n")
    while raw_lines and not raw_lines[0].strip():
        raw_lines.pop(0)
    while raw_lines and not raw_lines[-1].strip():
        raw_lines.pop()
    text = "\n".join(raw_lines)
    for pat in FORBIDDEN_YAML_PATTERNS:
        if pat.search(text):
            raise ValueError("节点配置包含禁止项（不允许包含 tun / external-controller / listeners / mixed-port）")

    # Auto-convert single-line shorthand `IP:PORT:USER:PASS` or `http://` / `socks5://`
    if "\n" not in text and not text.lstrip().startswith("-") and not re.match(r"^\s*proxies\s*:", text, re.IGNORECASE):
        parsed = config.parse_upstream_proxy(text.strip())

        def _yq(val: str) -> str:
            return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'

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
    # If user pasted a snippet starting with proxies: and trailing proxy-groups:/rules:, extract only the proxies section
    if re.match(r"^\s*proxies\s*:\s*$", lines[0], re.IGNORECASE):
        lines = lines[1:]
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
    names: list[str] = []
    relay_hops: set[str] = set()
    for ln in lines:
        if not ln.strip():
            continue
        stripped = ln[base_indent:] if len(ln) >= base_indent and ln[:base_indent].strip() == "" else ln.lstrip(" ")
        reindented.append("  " + stripped)
        m_dp = re.search(r"\bdialer-proxy\s*:\s*(?:\"([^\"]+)\"|'([^']+)'|([^,}\n#]+))", stripped)
        if m_dp:
            hop = (m_dp.group(1) or m_dp.group(2) or m_dp.group(3) or "").strip()
            if hop:
                relay_hops.add(hop)
        if stripped.startswith("-") and "{" in stripped:
            m_inline = re.search(r"(?:^-\s*\{|,\s*)\bname\s*:\s*(?:\"([^\"]+)\"|'([^']+)'|([^,}\s][^,}]*?))\s*(?:,|})", stripped)
            if m_inline:
                nm = (m_inline.group(1) or m_inline.group(2) or m_inline.group(3) or "").strip()
                if nm and nm not in names:
                    names.append(nm)
                continue
        m_line = re.match(r"^\s{0,4}(?:-\s+)?name\s*:\s*(?:\"([^\"]+)\"|'([^']+)'|([^#\n]+?))\s*(?:#.*)?$", stripped)
        if m_line:
            nm = (m_line.group(1) or m_line.group(2) or m_line.group(3) or "").strip()
            if nm and nm not in names:
                names.append(nm)

    if not names:
        raise ValueError("未能从节点 YAML 解析出 name 字段")
    landing = [n for n in names if n not in relay_hops] or names
    return "\n".join(reindented), landing


# Built-in Anthropic / Claude domain suffixes & IPv4 CIDRs for explicit route-hit classification & anti-leak guards
CLAUDE_CORE_SUFFIXES = (
    "claude.ai", "anthropic.com", "claude-staging.ai", "claude.com", "clau.de",
    "claudeusercontent.com", "ant.dev", "anthropic.dev", "anthropic.team", "antspace.dev",
    "claude.app", "claude.dev", "claude.new", "claude.site", "claudemcpclient.com",
    "claudemcpcontent.com", "claudestudio.com", "claudepages.dev", "claudeacademy.com",
    "chatbotclaude.com", "statsigapi.net", "statsig.com", "sentry.io", "datadoghq.com",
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
) -> tuple[str, list[str]]:
    port = config.validate_local_port(local_port)
    proxies_block, names = normalize_and_extract_proxy_names(proxies_yaml)
    quoted_names = "\n".join(f'      - "{n.replace(chr(34), chr(92) + chr(34))}"' for n in names)
    dl_rule = "" if allow_downloads_claude else "  - DOMAIN-SUFFIX,downloads.claude.ai,REJECT\n"
    ctrl_block = (
        f'external-controller: 127.0.0.1:{int(ctrl_port)}\nsecret: "{ctrl_secret}"\n'
        if (ctrl_port and ctrl_secret)
        else ""
    )
    stun_rules = "".join(f"  - AND,((NETWORK,UDP),(DST-PORT,{p})),REJECT\n" for p in WEBRTC_STUN_PORTS)
    doh_rules = "".join(f"  - DOMAIN-SUFFIX,{d},REJECT\n" for d in DOMESTIC_DOH_SUFFIXES)
    claude_domain_rules = "".join(f"  - DOMAIN-SUFFIX,{d},CLAUDE-DEDICATED\n" for d in CLAUDE_CORE_SUFFIXES)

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
  enable: false

proxies:
{proxies_block}

proxy-groups:
  - name: CLAUDE-DEDICATED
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
{quoted_names}

rules:
{dl_rule}{doh_rules}  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
{stun_rules}  - AND,((NETWORK,UDP),(IP-CIDR,160.79.104.0/21,no-resolve)),REJECT
  - AND,((NETWORK,UDP),(IP-CIDR,153.61.224.0/22,no-resolve)),REJECT
  - NETWORK,UDP,REJECT
  - IP-CIDR6,2607:6bc0::/48,REJECT,no-resolve
  - IP-CIDR,127.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,10.0.0.0/8,REJECT,no-resolve
  - IP-CIDR,100.64.0.0/10,REJECT,no-resolve
  - IP-CIDR,172.16.0.0/12,REJECT,no-resolve
  - IP-CIDR,192.168.0.0/16,REJECT,no-resolve
  - IP-CIDR,169.254.0.0/16,REJECT,no-resolve
  - IP-CIDR6,::/0,REJECT,no-resolve
  - IP-CIDR,160.79.104.0/21,CLAUDE-DEDICATED,no-resolve
  - IP-CIDR,153.61.224.0/22,CLAUDE-DEDICATED,no-resolve
{claude_domain_rules}  - MATCH,SLOT-PROXY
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

        ok, msg = test_mihomo_config_syntax(self.config_path, self.work_dir, self.mihomo_exe)
        if not ok:
            self._wipe_runtime_config()
            raise ValueError(f"Mihomo 节点配置校验失败: {msg[:240]}")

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
