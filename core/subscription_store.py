"""Pure-stdlib Clash subscription importer, encrypted store, node latency tester, and dialer-proxy composer.

Supports BOTH user architectures seamlessly:
  1. Self-Hosted Direct Encrypted Node (VLESS-Reality / Hysteria2 / Trojan / SS) — zero airport chaining needed.
  2. Subscription Relay + Static Residential IP Chain (`dialer-proxy`) — import any Clash/Mihomo subscription URL
     or YAML, test node TCP latency, pick a low-latency relay hop, and auto-compose a 2-hop Mihomo chain.

All subscription URLs and raw node credentials are encrypted at rest via Windows DPAPI / macOS Keychain.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import gzip
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import secret_store
import slot_mihomo

_SUB_LOCK = threading.RLock()
MAX_SUB_BYTES = 8 * 1024 * 1024

_REGION_RULES = (
    ("US", "美国", ("美国", "美國", "美西", "美东", "美東", "洛杉矶", "洛杉磯", "圣何塞", "聖何塞", "硅谷", "西雅图", "西雅圖", "纽约", "紐約", "达拉斯", "達拉斯", "芝加哥", "凤凰城", "鳳凰城", "usa", "united states", "us-", " us ", "🇺🇸")),
    ("SG", "新加坡", ("新加坡", "狮城", "獅城", "singapore", "sg-", " sg ", "🇸🇬")),
    ("JP", "日本", ("日本", "东京", "東京", "大阪", "japan", "tokyo", "osaka", "jp-", " jp ", "🇯🇵")),
    ("HK", "香港", ("香港", "hong kong", "hongkong", "hk-", " hk ", "🇭🇰")),
    ("TW", "台湾", ("台湾", "台灣", "台北", "臺北", "彰化", "taiwan", "taipei", "tw-", " tw ", "🇹🇼")),
    ("UK", "英国", ("英国", "英國", "伦敦", "倫敦", "united kingdom", "london", "uk-", " uk ", "🇬🇧")),
    ("KR", "韩国", ("韩国", "韓國", "首尔", "首爾", "korea", "seoul", "kr-", " kr ", "🇰🇷")),
    ("DE", "德国", ("德国", "德國", "法兰克福", "法蘭克福", "germany", "frankfurt", "de-", " de ", "🇩🇪")),
    ("CA", "加拿大", ("加拿大", "温哥华", "溫哥華", "多伦多", "多倫多", "canada", "ca-", " ca ", "🇨🇦")),
    ("AU", "澳大利亚", ("澳洲", "澳大利亚", "澳大利亞", "悉尼", "australia", "sydney", "au-", " au ", "🇦🇺")),
    ("NL", "荷兰", ("荷兰", "荷蘭", "阿姆斯特丹", "netherlands", "nl-", " nl ", "🇳🇱")),
    ("FR", "法国", ("法国", "法國", "巴黎", "france", "paris", "fr-", " fr ", "🇫🇷")),
)


def infer_region_from_name(name: str) -> tuple[str, str]:
    low = f" {str(name or '').lower()} "
    for code, label, hints in _REGION_RULES:
        for h in hints:
            if h in low:
                return code, label
    return "OTHER", "其他"


def parse_subscription_userinfo(header_val: str) -> dict:
    """Parse standard Clash `Subscription-Userinfo: upload=...; download=...; total=...; expire=...` header."""
    raw = str(header_val or "").strip()
    if not raw:
        return {}
    vals: dict[str, int] = {}
    for part in raw.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        try:
            vals[k] = int(float(v.strip()))
        except ValueError:
            continue
    if not vals:
        return {}
    up = max(0, vals.get("upload", 0))
    down = max(0, vals.get("download", 0))
    used = up + down
    total = max(0, vals.get("total", 0))
    exp = max(0, vals.get("expire", 0))
    gb = 1024.0 ** 3
    used_pct = round(min(100.0, (used / total) * 100.0), 1) if total > 0 else 0.0
    exp_str = time.strftime("%Y-%m-%d", time.localtime(exp)) if exp > 0 else ""
    return {
        "upload": up,
        "download": down,
        "used": used,
        "total": total,
        "used_gb": round(used / gb, 2),
        "total_gb": round(total / gb, 2),
        "used_pct": used_pct,
        "expire": exp,
        "expire_str": exp_str,
    }


def _extract_field_from_block(block_lines: list[str], key: str) -> str:
    pat = re.compile(rf"^\s*(?:-\s+)?[\"']?{re.escape(key)}[\"']?\s*:\s*(\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|.+?)(?:\s+#.*)?$")
    sub_indents = [len(ln) - len(ln.lstrip(" ")) for ln in block_lines[1:] if ln.strip() and not ln.strip().startswith("#")]
    max_top_indent = max(4, (min(sub_indents) + 1) if sub_indents else 4)
    for idx, ln in enumerate(block_lines):
        indent = len(ln) - len(ln.lstrip(" "))
        if idx > 0 and indent > max_top_indent:
            continue
        m = pat.match(ln)
        if m:
            return slot_mihomo._unquote_yaml_scalar(m.group(1))
    return ""


_PROXY_URI_SCHEMES = frozenset({"vmess", "vless", "trojan", "ss", "hysteria2", "hy2", "tuic", "socks5", "socks", "http", "https"})


def _decode_base64_flex(text: str) -> str:
    compact = re.sub(r"\s+", "", str(text or ""))
    if len(compact) < 16 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return ""
    pad = "=" * ((4 - len(compact) % 4) % 4)
    for fn in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            raw = fn((compact + pad).encode("ascii"))
            decoded = raw.decode("utf-8")
            if decoded and "\x00" not in decoded:
                return decoded
        except Exception:
            continue
    return ""


def _maybe_decode_base64_yaml(text: str) -> str:
    s = text.strip()
    if not s or re.search(r"(?im)^\s*(?:proxies|proxy)\s*:", s) or s.startswith("- "):
        return text
    decoded = _decode_base64_flex(s)
    if decoded and (re.search(r"(?im)^\s*(?:proxies|proxy)\s*:", decoded) or decoded.lstrip().startswith("- ")):
        return decoded
    return text


def _build_node_record(name: str, ptype: str, server: str, port: int, raw_yaml: str) -> dict:
    rc, rl = infer_region_from_name(name)
    return {
        "name": name,
        "type": ptype,
        "server": server,
        "port": port,
        "region_code": rc,
        "region_label": rl,
        "raw_yaml": raw_yaml,
    }


def _dedupe_node_name(name: str, server: str, port: int, seen_exact: set[tuple[str, str, int]], seen_names: set[str]) -> str:
    exact = (name, server, port)
    if exact in seen_exact:
        return ""
    seen_exact.add(exact)
    cand = name
    idx = 2
    while cand in seen_names:
        cand = f"{name} #{idx}"
        idx += 1
    seen_names.add(cand)
    return cand


def _try_parse_json_proxies(text: str) -> list[dict]:
    s = text.strip()
    if not s or s[0] not in ("{", "["):
        return []
    try:
        obj = json.loads(s)
    except Exception:
        return []
    items = None
    if isinstance(obj, list):
        items = obj
    elif isinstance(obj, dict):
        items = obj.get("proxies") if isinstance(obj.get("proxies"), list) else obj.get("Proxy")
    if not isinstance(items, list):
        return []
    nodes: list[dict] = []
    seen_exact: set[tuple[str, str, int]] = set()
    seen_names: set[str] = set()
    for it in items:
        if not isinstance(it, dict):
            continue
        name = str(it.get("name") or "").strip()
        ptype = str(it.get("type") or "").strip().lower()
        server = str(it.get("server") or "").strip()
        try:
            port = int(it.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not name or not ptype or not server or port < 1 or port > 65535:
            continue
        uniq = _dedupe_node_name(name, server, port, seen_exact, seen_names)
        if not uniq:
            continue
        d = dict(it)
        d["name"] = uniq
        d["port"] = port
        nodes.append(_build_node_record(uniq, ptype, server, port, "- " + json.dumps(d, ensure_ascii=False)))
    return nodes


def _truthy_param(val: str) -> bool:
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")


def _parse_single_proxy_uri(line: str) -> dict | None:
    raw = str(line or "").strip()
    sep = "://"
    if sep not in raw:
        return None
    scheme = raw.split(sep, 1)[0].strip().lower()
    if scheme not in _PROXY_URI_SCHEMES:
        return None

    try:
        if scheme == "vmess":
            payload = raw.split(sep, 1)[1].split("#", 1)[0].strip()
            dec = _decode_base64_flex(payload)
            if not dec:
                return None
            j = json.loads(dec)
            if not isinstance(j, dict):
                return None
            server = str(j.get("add") or "").strip()
            port = int(j.get("port") or 0)
            uid = str(j.get("id") or "").strip()
            if not server or port < 1 or port > 65535 or not uid:
                return None
            name = str(j.get("ps") or f"vmess-{server}:{port}").strip()
            d: dict = {
                "name": name,
                "type": "vmess",
                "server": server,
                "port": port,
                "uuid": uid,
                "alterId": int(j.get("aid") or 0),
                "cipher": str(j.get("scy") or "auto"),
                "udp": False,
            }
            if str(j.get("tls") or "").lower() in ("tls", "1", "true"):
                d["tls"] = True
                sni = str(j.get("sni") or j.get("host") or "").strip()
                if sni:
                    d["servername"] = sni
                if _truthy_param(str(j.get("skip-cert-verify") or "")):
                    d["skip-cert-verify"] = True
                if j.get("fp"):
                    d["client-fingerprint"] = str(j["fp"])
                if j.get("alpn"):
                    d["alpn"] = [x.strip() for x in str(j["alpn"]).split(",") if x.strip()]
            net = str(j.get("net") or "tcp").lower()
            if net in ("ws", "grpc", "h2", "httpupgrade"):
                d["network"] = net
                path = str(j.get("path") or "").strip()
                host = str(j.get("host") or "").strip()
                if net in ("ws", "httpupgrade"):
                    ws_opts: dict = {}
                    if path:
                        ws_opts["path"] = path
                    if host:
                        ws_opts["headers"] = {"Host": host}
                    if net == "httpupgrade":
                        ws_opts["v2ray-http-upgrade"] = True
                        d["network"] = "ws"
                    if ws_opts:
                        d["ws-opts"] = ws_opts
                elif net == "grpc" and path:
                    d["grpc-opts"] = {"grpc-service-name": path}
                elif net == "h2":
                    h2_opts: dict = {}
                    if path:
                        h2_opts["path"] = path
                    if host:
                        h2_opts["host"] = [h.strip() for h in host.split(",") if h.strip()]
                    if h2_opts:
                        d["h2-opts"] = h2_opts
            return d

        if scheme == "ss":
            rest = raw.split(sep, 1)[1]
            frag = ""
            if "#" in rest:
                rest, frag = rest.split("#", 1)
            query = ""
            if "?" in rest:
                rest, query = rest.split("?", 1)
            q = urllib.parse.parse_qs(query, keep_blank_values=False)
            method = password = server = ""
            port = 0
            if "@" in rest:
                userinfo, hostport = rest.rsplit("@", 1)
                if ":" in userinfo:
                    method, password = userinfo.split(":", 1)
                    method, password = urllib.parse.unquote(method), urllib.parse.unquote(password)
                else:
                    dec_u = _decode_base64_flex(urllib.parse.unquote(userinfo))
                    if ":" not in dec_u:
                        return None
                    method, password = dec_u.split(":", 1)
                u_hp = urllib.parse.urlsplit(f"http://{hostport}")
                server = u_hp.hostname or ""
                port = int(u_hp.port or 0)
            else:
                dec_all = _decode_base64_flex(rest)
                if "@" not in dec_all:
                    return None
                mp, hp = dec_all.rsplit("@", 1)
                if ":" not in mp:
                    return None
                method, password = mp.split(":", 1)
                u_hp = urllib.parse.urlsplit(f"http://{hp}")
                server = u_hp.hostname or ""
                port = int(u_hp.port or 0)
            if not method or not server or port < 1 or port > 65535:
                return None
            name = urllib.parse.unquote(frag).strip() or f"ss-{server}:{port}"
            d = {"name": name, "type": "ss", "server": server, "port": port, "cipher": method, "password": password, "udp": False}
            plugin_raw = (q.get("plugin") or [""])[0]
            if plugin_raw:
                p_parts = plugin_raw.split(";")
                pname = p_parts[0].strip().lower()
                if pname in ("obfs-local", "simple-obfs"):
                    opts = dict(kv.split("=", 1) for kv in p_parts[1:] if "=" in kv)
                    d["plugin"] = "obfs"
                    d["plugin-opts"] = {
                        "mode": opts.get("obfs", "http"),
                        "host": opts.get("obfs-host", ""),
                    }
            return d

        u = urllib.parse.urlsplit(raw)
        server = u.hostname or ""
        port = int(u.port or (443 if scheme in ("https", "vless", "trojan", "hysteria2", "hy2", "tuic") else 0))
        if not server or port < 1 or port > 65535:
            return None
        q = urllib.parse.parse_qs(u.query, keep_blank_values=False)

        def _qp(*keys: str) -> str:
            for k in keys:
                vals = q.get(k)
                if vals and vals[0]:
                    return vals[0]
            return ""

        name = urllib.parse.unquote(u.fragment).strip() or f"{scheme}-{server}:{port}"

        if scheme == "vless":
            uid = urllib.parse.unquote(u.username or "")
            if not uid:
                return None
            d = {"name": name, "type": "vless", "server": server, "port": port, "uuid": uid, "udp": False}
            sec = _qp("security").lower()
            if sec in ("tls", "reality"):
                d["tls"] = True
            sni = _qp("sni", "servername", "peer")
            if sni:
                d["servername"] = sni
            flow = _qp("flow")
            if flow:
                d["flow"] = flow
            fp = _qp("fp", "client-fingerprint")
            if fp:
                d["client-fingerprint"] = fp
            if _truthy_param(_qp("allowInsecure", "insecure")):
                d["skip-cert-verify"] = True
            alpn = _qp("alpn")
            if alpn:
                d["alpn"] = [x.strip() for x in alpn.split(",") if x.strip()]
            pbk = _qp("pbk")
            if pbk or sec == "reality":
                ropts: dict = {}
                if pbk:
                    ropts["public-key"] = pbk
                sid = _qp("sid")
                if sid:
                    ropts["short-id"] = sid
                if ropts:
                    d["reality-opts"] = ropts
            net = _qp("type").lower()
            if net in ("ws", "grpc", "h2", "httpupgrade"):
                d["network"] = net
                path = _qp("path")
                host = _qp("host")
                if net in ("ws", "httpupgrade"):
                    ws_o: dict = {}
                    if path:
                        ws_o["path"] = path
                    if host:
                        ws_o["headers"] = {"Host": host}
                    if net == "httpupgrade":
                        ws_o["v2ray-http-upgrade"] = True
                        d["network"] = "ws"
                    if ws_o:
                        d["ws-opts"] = ws_o
                elif net == "grpc":
                    sn = _qp("serviceName")
                    if sn:
                        d["grpc-opts"] = {"grpc-service-name": sn}
                elif net == "h2":
                    h2_o: dict = {}
                    if path:
                        h2_o["path"] = path
                    if host:
                        h2_o["host"] = [h.strip() for h in host.split(",") if h.strip()]
                    if h2_o:
                        d["h2-opts"] = h2_o
            return d

        if scheme == "trojan":
            pwd = urllib.parse.unquote(u.username or "")
            if not pwd:
                return None
            d = {"name": name, "type": "trojan", "server": server, "port": port, "password": pwd, "udp": False}
            sni = _qp("sni", "peer", "servername")
            if sni:
                d["sni"] = sni
            if _truthy_param(_qp("allowInsecure", "insecure")):
                d["skip-cert-verify"] = True
            fp = _qp("fp", "client-fingerprint")
            if fp:
                d["client-fingerprint"] = fp
            alpn = _qp("alpn")
            if alpn:
                d["alpn"] = [x.strip() for x in alpn.split(",") if x.strip()]
            net = _qp("type").lower()
            if net in ("ws", "grpc"):
                d["network"] = net
                if net == "ws":
                    ws_o = {}
                    if _qp("path"):
                        ws_o["path"] = _qp("path")
                    if _qp("host"):
                        ws_o["headers"] = {"Host": _qp("host")}
                    if ws_o:
                        d["ws-opts"] = ws_o
                elif net == "grpc" and _qp("serviceName"):
                    d["grpc-opts"] = {"grpc-service-name": _qp("serviceName")}
            return d

        if scheme in ("hysteria2", "hy2"):
            auth = urllib.parse.unquote(u.username or "")
            if u.password:
                auth = f"{auth}:{urllib.parse.unquote(u.password)}"
            if not auth:
                return None
            d = {"name": name, "type": "hysteria2", "server": server, "port": port, "password": auth}
            sni = _qp("sni", "peer")
            if sni:
                d["sni"] = sni
            if _truthy_param(_qp("insecure", "allowInsecure")):
                d["skip-cert-verify"] = True
            obfs = _qp("obfs")
            if obfs and obfs.lower() != "none":
                d["obfs"] = obfs
                if _qp("obfs-password"):
                    d["obfs-password"] = _qp("obfs-password")
            if _qp("pinSHA256"):
                d["fingerprint"] = _qp("pinSHA256")
            if _qp("alpn"):
                d["alpn"] = [x.strip() for x in _qp("alpn").split(",") if x.strip()]
            return d

        if scheme == "tuic":
            uid = urllib.parse.unquote(u.username or "")
            pwd = urllib.parse.unquote(u.password or "")
            if not uid:
                return None
            d = {"name": name, "type": "tuic", "server": server, "port": port, "uuid": uid, "password": pwd}
            if _qp("sni"):
                d["sni"] = _qp("sni")
            if _qp("alpn"):
                d["alpn"] = [x.strip() for x in _qp("alpn").split(",") if x.strip()]
            if _qp("congestion_control"):
                d["congestion-controller"] = _qp("congestion_control")
            if _qp("udp_relay_mode"):
                d["udp-relay-mode"] = _qp("udp_relay_mode")
            if _truthy_param(_qp("allow_insecure", "insecure")):
                d["skip-cert-verify"] = True
            if _truthy_param(_qp("disable_sni")):
                d["disable-sni"] = True
            return d

        if scheme in ("socks5", "socks", "http", "https"):
            ptype = "socks5" if scheme in ("socks5", "socks") else "http"
            d = {"name": name, "type": ptype, "server": server, "port": port}
            if u.username:
                d["username"] = urllib.parse.unquote(u.username)
            if u.password:
                d["password"] = urllib.parse.unquote(u.password)
            if scheme == "https":
                d["tls"] = True
            if ptype == "socks5":
                d["udp"] = False
            return d
    except Exception:
        return None
    return None


def _parse_proxy_uri_lines(text: str) -> list[dict]:
    def _scan(src: str) -> list[dict]:
        nodes: list[dict] = []
        seen_exact: set[tuple[str, str, int]] = set()
        seen_names: set[str] = set()
        for ln in src.replace("\r\n", "\n").replace("\r", "\n").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            d = _parse_single_proxy_uri(s)
            if not d:
                continue
            uniq = _dedupe_node_name(d["name"], d["server"], int(d["port"]), seen_exact, seen_names)
            if not uniq:
                continue
            d["name"] = uniq
            nodes.append(_build_node_record(uniq, d["type"], d["server"], int(d["port"]), "- " + json.dumps(d, ensure_ascii=False)))
        return nodes

    direct = _scan(text)
    if direct:
        return direct
    decoded = _decode_base64_flex(text)
    if decoded:
        return _scan(decoded)
    return []


def _extract_proxy_provider_urls(yaml_text: str) -> list[str]:
    lines = str(yaml_text or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").splitlines()
    in_pp = False
    urls: list[str] = []
    for ln in lines:
        if not in_pp:
            if re.match(r"^proxy-providers\s*:\s*(?:#.*)?$", ln, re.IGNORECASE):
                in_pp = True
            continue
        if ln and not ln[0].isspace() and not ln.lstrip().startswith("#"):
            break
        m = re.match(r"^\s+[\"']?url[\"']?\s*:\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s#]+))", ln, re.IGNORECASE)
        if m:
            u = (m.group(1) or m.group(2) or m.group(3) or "").strip()
            if u.startswith(("http://", "https://")) and u not in urls:
                urls.append(u)
                if len(urls) >= 3:
                    break
    return urls


def parse_clash_proxies_yaml(yaml_text: str) -> list[dict]:
    """Universal subscription parser: Clash/Mihomo YAML, Clash JSON, and Base64/plaintext proxy URI lists."""
    if not isinstance(yaml_text, str) or not yaml_text.strip():
        raise ValueError("订阅内容为空")
    raw_clean = yaml_text.lstrip("\ufeff")
    head_low = raw_clean.lstrip()[:200].lower()
    if head_low.startswith("<!doctype html") or head_low.startswith("<html"):
        raise ValueError("订阅链接返回了网页 HTML（可能是订阅已过期、需要登录或被 Cloudflare 拦截），请检查链接或改用「直接粘贴 Clash YAML / 节点链接」")

    # 1. Clash JSON config (`{"proxies": [...]}`) or JSON array of proxy dicts
    json_nodes = _try_parse_json_proxies(raw_clean)
    if json_nodes:
        return json_nodes

    text = _maybe_decode_base64_yaml(raw_clean).lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")

    # 2. Prefer top-level `proxies:` / `Proxy:` (zero indent) so indented `proxies:` inside `proxy-groups:` is never matched first
    start_idx = 0
    found_proxies_hdr = False
    empty_proxies_hdr = False
    for idx, ln in enumerate(lines):
        if re.match(r"^(?:proxies|proxy)\s*:\s*\[\s*\]\s*(?:#.*)?$", ln, re.IGNORECASE):
            empty_proxies_hdr = True
            break
        if re.match(r"^(?:proxies|proxy)\s*:\s*(?:#.*)?$", ln, re.IGNORECASE):
            start_idx = idx + 1
            found_proxies_hdr = True
            break
    if not found_proxies_hdr and not empty_proxies_hdr:
        for idx, ln in enumerate(lines):
            if re.match(r"^\s*(?:proxies|proxy)\s*:\s*(?:#.*)?$", ln, re.IGNORECASE):
                start_idx = idx + 1
                found_proxies_hdr = True
                break

    section_lines: list[str] = []
    if not empty_proxies_hdr:
        for ln in lines[start_idx:]:
            if found_proxies_hdr and ln and not ln[0].isspace() and not ln.lstrip().startswith("#") and not ln.lstrip().startswith("-"):
                break
            if (not found_proxies_hdr) and re.match(r"^(?:proxy-groups|rules|rule-providers|proxy-providers)\s*:", ln, re.IGNORECASE):
                break
            section_lines.append(ln)

    non_empty = [ln for ln in section_lines if ln.strip() and not ln.strip().startswith("#")]
    dash_indents = [len(ln) - len(ln.lstrip(" ")) for ln in non_empty if ln.lstrip(" ").startswith("-")]

    nodes: list[dict] = []
    if dash_indents:
        item_indent = min(dash_indents)
        chunks: list[list[str]] = []
        cur: list[str] = []
        for ln in section_lines:
            if not ln.strip() or ln.strip().startswith("#"):
                continue
            ind = len(ln) - len(ln.lstrip(" "))
            if ind == item_indent and ln.lstrip(" ").startswith("-"):
                if cur:
                    chunks.append(cur)
                cur = [ln[item_indent:]]
            elif cur:
                ded = ln[item_indent:] if len(ln) >= item_indent and ln[:item_indent].strip() == "" else ln
                cur.append(ded)
        if cur:
            chunks.append(cur)

        seen_names: set[str] = set()
        for ch in chunks:
            first = ch[0].strip()
            if first.startswith("-") and first[1:].lstrip().startswith("{"):
                imap = slot_mihomo.parse_inline_yaml_mapping(" ".join(x.strip() for x in ch))
                name = imap.get("name", "")
                ptype = imap.get("type", "").lower()
                server = imap.get("server", "")
                port_s = imap.get("port", "")
            else:
                name = _extract_field_from_block(ch, "name")
                ptype = _extract_field_from_block(ch, "type").lower()
                server = _extract_field_from_block(ch, "server")
                port_s = _extract_field_from_block(ch, "port")

            if not name or not ptype or not server:
                continue
            try:
                port = int(port_s)
            except ValueError:
                port = 0
            if port < 1 or port > 65535:
                continue
            if name in seen_names:
                continue
            seen_names.add(name)
            nodes.append(_build_node_record(name, ptype, server, port, "\n".join(ch)))

    if nodes:
        return nodes

    # 3. Universal fallback: Base64 or plaintext proxy URI list (V2Ray / Shadowrocket / Xray / Sub-Link)
    uri_nodes = _parse_proxy_uri_lines(raw_clean)
    if uri_nodes:
        return uri_nodes

    if _extract_proxy_provider_urls(text):
        raise ValueError("该配置将节点放在 proxy-providers 远程链接中；请直接使用 URL 订阅导入，或直接粘贴节点列表")
    if not dash_indents:
        raise ValueError("未能在订阅中识别出 Clash YAML、JSON 或 Base64/明文节点链接，请确认订阅链接有效")
    raise ValueError("未能解析出有效代理节点（缺少 name / type / server / port 字段）")


_CLASH_FAKE_IP_NET = ipaddress.IPv4Network("198.18.0.0/15")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")


def _is_forbidden_ssrf_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(addr, ipaddress.IPv4Address):
        if addr in _CLASH_FAKE_IP_NET:
            return False
        if addr in _CGNAT_NET:
            return True
    return bool(addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_unspecified or addr.is_multicast)


def _decompress_bounded(raw: bytes, enc: str, max_bytes: int = MAX_SUB_BYTES) -> bytes:
    """Safely decompress gzip/deflate responses without allowing zip-bomb memory exhaustion."""
    if enc == "gzip":
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(raw, max_bytes + 1)
        if len(out) > max_bytes or dec.unconsumed_tail:
            raise ValueError(f"解压后的订阅文件超过 {max_bytes // (1024 * 1024)}MB 大小限制")
        tail = dec.flush(max_bytes + 1 - len(out))
        out += tail
        if len(out) > max_bytes:
            raise ValueError(f"解压后的订阅文件超过 {max_bytes // (1024 * 1024)}MB 大小限制")
        return out
    if enc == "deflate":
        last_err: Exception | None = None
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                dec = zlib.decompressobj(wbits)
                out = dec.decompress(raw, max_bytes + 1)
                if len(out) > max_bytes or dec.unconsumed_tail:
                    raise ValueError(f"解压后的订阅文件超过 {max_bytes // (1024 * 1024)}MB 大小限制")
                tail = dec.flush(max_bytes + 1 - len(out))
                out += tail
                if len(out) > max_bytes:
                    raise ValueError(f"解压后的订阅文件超过 {max_bytes // (1024 * 1024)}MB 大小限制")
                return out
            except zlib.error as exc:
                last_err = exc
        if last_err is not None:
            raise last_err
    return raw


def _validate_sub_url(url: str, *, allow_loopback: bool = False) -> str:
    clean = str(url or "").strip()
    if not clean or len(clean) > 2048 or any(ord(c) < 32 for c in clean):
        raise ValueError("请输入有效的 http:// 或 https:// 订阅链接")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("订阅链接仅支持 http:// 或 https:// 协议")
    host = parsed.hostname.lower()
    if not allow_loopback:
        if host in ("localhost",) or host.endswith((".localhost", ".local")):
            raise ValueError("禁止导入本机回环地址作为订阅源")
        try:
            ip = ipaddress.ip_address(host)
            if _is_forbidden_ssrf_ip(ip):
                raise ValueError("禁止导入私网/回环 IP 作为订阅源")
        except ValueError as exc:
            if "禁止" in str(exc):
                raise
            # Domain name: best-effort DNS SSRF guard (allows Clash Fake-IP 198.18.0.0/15)
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme.lower() == "https" else 80), type=socket.SOCK_STREAM)
                for fam, _st, _pr, _cn, sa in infos[:4]:
                    try:
                        rip = ipaddress.ip_address(sa[0])
                        if _is_forbidden_ssrf_ip(rip):
                            raise ValueError("禁止导入解析到私网/回环地址的订阅域名")
                    except ValueError as exc2:
                        if "禁止" in str(exc2):
                            raise
            except OSError:
                pass
    return clean


def _http_fetch_sub_text(url: str, *, user_agent: str, timeout: float, allow_loopback: bool, direct_no_proxy: bool = False) -> tuple[str, dict]:
    class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            _validate_sub_url(newurl, allow_loopback=allow_loopback)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": "text/yaml, application/yaml, text/plain, */*",
            "Accept-Encoding": "gzip, deflate",
        },
    )
    handlers: list = [_SafeRedirectHandler()]
    if direct_no_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_SUB_BYTES + 1)
        if len(raw) > MAX_SUB_BYTES:
            raise ValueError(f"订阅文件超过 {MAX_SUB_BYTES // (1024 * 1024)}MB 大小限制")
        enc = str(resp.headers.get("Content-Encoding") or "").strip().lower()
        if enc in ("gzip", "deflate"):
            raw = _decompress_bounded(raw, enc, MAX_SUB_BYTES)
        userinfo = parse_subscription_userinfo(resp.headers.get("Subscription-Userinfo", ""))
        text = raw.decode("utf-8", errors="replace")
    return text, userinfo


def fetch_subscription_url(url: str, timeout: float = 15.0, *, allow_loopback: bool = False, _depth: int = 0) -> dict:
    clean_url = _validate_sub_url(url, allow_loopback=allow_loopback)
    last_err: Exception | None = None
    userinfo: dict = {}

    for ua in ("clash.meta/v1.18.0", "clash-verge/v2.2.3"):
        try:
            try:
                text, ui = _http_fetch_sub_text(clean_url, user_agent=ua, timeout=timeout, allow_loopback=allow_loopback)
            except urllib.error.HTTPError:
                raise
            except (urllib.error.URLError, OSError):
                # Fallback to direct fetch if host OS system proxy is stale/refused
                text, ui = _http_fetch_sub_text(clean_url, user_agent=ua, timeout=timeout, allow_loopback=allow_loopback, direct_no_proxy=True)
        except Exception as exc:
            last_err = exc
            continue
        if ui and not userinfo:
            userinfo = ui
        try:
            nodes = parse_clash_proxies_yaml(text)
            return {"ok": True, "url": clean_url, "userinfo": userinfo, "nodes": nodes}
        except ValueError as exc:
            last_err = exc
            # 1-hop SSRF-validated resolution for Clash configs using `proxy-providers:` URLs
            if _depth == 0:
                prov_urls = _extract_proxy_provider_urls(text)
                if prov_urls:
                    merged: list[dict] = []
                    seen_names: set[str] = set()
                    for pu in prov_urls:
                        try:
                            sub_res = fetch_subscription_url(pu, timeout=timeout, allow_loopback=allow_loopback, _depth=1)
                        except Exception:
                            continue
                        for nd in sub_res.get("nodes") or []:
                            if nd["name"] in seen_names:
                                continue
                            seen_names.add(nd["name"])
                            merged.append(nd)
                    if merged:
                        return {"ok": True, "url": clean_url, "userinfo": userinfo, "nodes": merged}
    raise last_err or ValueError("未能从订阅链接解析出有效代理节点")


def _is_safe_latency_target(host: str, port: int, *, allow_loopback: bool = False) -> bool:
    if allow_loopback:
        return True
    h = str(host or "").strip().lower().strip("[]").rstrip(".")
    if not h or h == "localhost" or h.endswith((".localhost", ".local")):
        return False
    try:
        ip = ipaddress.ip_address(h)
        return not _is_forbidden_ssrf_ip(ip)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, port, type=socket.SOCK_STREAM)
        for _fam, _st, _pr, _cn, sa in infos[:4]:
            try:
                if _is_forbidden_ssrf_ip(ipaddress.ip_address(sa[0])):
                    return False
            except ValueError:
                continue
    except OSError:
        return False
    return True


def test_nodes_latency(nodes: list[dict], max_workers: int = 12, timeout: float = 2.5, *, allow_loopback: bool = False) -> dict[str, int]:
    """Measure concurrent TCP handshake latency (ms) to each node's server:port (-1 on timeout/error/SSRF)."""
    if not nodes:
        return {}

    def _probe(n: dict) -> tuple[str, int]:
        name = str(n.get("name") or "")
        host = str(n.get("server") or "")
        port = int(n.get("port") or 0)
        if not host or port < 1 or port > 65535:
            return name, -1
        if not _is_safe_latency_target(host, port, allow_loopback=allow_loopback):
            return name, -1
        t0 = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                ms = max(1, int(round((time.monotonic() - t0) * 1000.0)))
                return name, ms
        except OSError:
            return name, -1

    results: dict[str, int] = {}
    with ThreadPoolExecutor(max_workers=min(max_workers, len(nodes))) as ex:
        for nm, ms in ex.map(_probe, nodes):
            results[nm] = ms
    return results


def _yaml_quote(val: str) -> str:
    return '"' + str(val).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _trim_yaml_blank_edges(raw: str) -> str:
    lines = str(raw or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def _dedent_norm_block(block: str) -> str:
    return "\n".join(ln[2:] if ln.startswith("  ") else ln for ln in block.splitlines())


def compose_chained_mihomo_yaml(relay_raw_yaml: str, relay_name: str, residential_raw: str) -> str:
    """Compose a valid 2-hop Mihomo YAML: front relay node + static residential landing node (`dialer-proxy`)."""
    r_yaml = _trim_yaml_blank_edges(relay_raw_yaml)
    r_name = str(relay_name or "").strip()
    res_raw = _trim_yaml_blank_edges(residential_raw)
    if not r_yaml or not r_name:
        raise ValueError("请先选择一条有效的前置中转节点")
    if re.search(r"[\"']?\bdialer-proxy[\"']?\s*:", r_yaml):
        raise ValueError("所选前置中转节点自带 dialer-proxy 依赖，请换选单跳常规中转节点")
    if not res_raw:
        raise ValueError("请填写静态住宅落地代理（如 IP:端口:用户名:密码、节点链接或单节点 YAML）")

    # Normalize relay block cleanly before chaining
    r_norm, r_names = slot_mihomo.normalize_and_extract_proxy_names(r_yaml)
    r_clean = _dedent_norm_block(r_norm)
    r_actual_name = r_names[0] if r_names else r_name

    # Convert residential share URI, shorthand, or single-node YAML and force dialer-proxy -> r_actual_name
    if "\n" not in res_raw and not res_raw.lstrip().startswith("-") and not re.match(r"^\s*(?:proxies|proxy)\s*:", res_raw, re.IGNORECASE):
        t_res = res_raw.strip()
        uri_dict = None
        if "://" in t_res and t_res.split("://", 1)[0].strip().lower() in ("vmess", "vless", "trojan", "ss", "hysteria2", "hy2", "tuic"):
            uri_dict = _parse_single_proxy_uri(t_res)
            if not uri_dict:
                raise ValueError("无法解析静态住宅落地节点分享链接")
        if uri_dict:
            if uri_dict["name"] == r_actual_name:
                uri_dict["name"] = f"{r_actual_name}-Landing"
            uri_dict["dialer-proxy"] = r_actual_name
            landing_yaml = "- " + json.dumps(uri_dict, ensure_ascii=False)
        else:
            parsed = config.parse_upstream_proxy(t_res, allow_hostname=True)
            exit_name = "Residential-Exit-Hop" if r_actual_name == "Residential-Exit" else "Residential-Exit"
            fields = [
                f"name: {_yaml_quote(exit_name)}",
                f"type: {parsed['scheme']}",
                f"server: {parsed['host']}",
                f"port: {parsed['port']}",
            ]
            if parsed.get("username"):
                fields.append(f"username: {_yaml_quote(parsed['username'])}")
                fields.append(f"password: {_yaml_quote(parsed['password'])}")
            if parsed["scheme"] == "socks5":
                fields.append("udp: false")
            fields.append(f"dialer-proxy: {_yaml_quote(r_actual_name)}")
            landing_yaml = "- {" + ", ".join(fields) + "}"
    else:
        res_block, res_names = slot_mihomo.normalize_and_extract_proxy_names(res_raw)
        lines = _dedent_norm_block(res_block).splitlines()
        dp_val = f"dialer-proxy: {_yaml_quote(r_actual_name)}"
        # Avoid duplicate proxy name if landing YAML shares the exact name of the relay hop
        if res_names and res_names[0] == r_actual_name:
            new_nm = f"{r_actual_name}-Landing"
            nm_val = f"name: {_yaml_quote(new_nm)}"
            lines[0] = re.sub(
                r"[\"']?\bname[\"']?\s*:\s*(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|[^,}\n#]+)",
                lambda _m: nm_val,
                lines[0],
                count=1,
            )
        if len(lines) == 1 and lines[0].lstrip().startswith("-") and "{" in lines[0] and "}" in lines[0]:
            # Strip any trailing comment after the closing brace
            rbrace = lines[0].rfind("}")
            head = lines[0][: rbrace + 1].rstrip()
            if re.search(r"[\"']?\bdialer-proxy[\"']?\s*:", head):
                lines[0] = re.sub(
                    r"[\"']?\bdialer-proxy[\"']?\s*:\s*(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^']|'')*'|[^,}\n#]+)",
                    lambda _m: dp_val,
                    head,
                    count=1,
                )
            else:
                inner_end = head[:-1].rstrip().rstrip(",")
                lines[0] = f"{inner_end}, {dp_val}" + "}"
        else:
            replaced = False
            new_lines: list[str] = []
            for ln in lines:
                if re.match(r"^\s*[\"']?dialer-proxy[\"']?\s*:", ln):
                    indent = ln[: len(ln) - len(ln.lstrip(" "))]
                    new_lines.append(f"{indent}{dp_val}")
                    replaced = True
                else:
                    new_lines.append(ln)
            if not replaced:
                new_lines.append(f"  {dp_val}")
            lines = new_lines
        landing_yaml = "\n".join(lines)

    combined = f"{r_clean}\n{landing_yaml}"
    # Validate syntax & landing node extraction right away
    slot_mihomo.normalize_and_extract_proxy_names(combined)
    return combined


def compose_direct_sub_mihomo_yaml(node_raw_yaml: str, node_name: str) -> str:
    """Compose a strictly single-node Mihomo YAML for direct airport subscription mode (no auto-switching)."""
    n_yaml = _trim_yaml_blank_edges(node_raw_yaml)
    n_name = str(node_name or "").strip()
    if not n_yaml or not n_name:
        raise ValueError("请先从已导入的订阅中选择一条有效的代理节点")
    if re.search(r"[\"']?\bdialer-proxy[\"']?\s*:", n_yaml):
        raise ValueError("该订阅节点自带 dialer-proxy 前置依赖，无法单节点直连，请改选普通单跳节点")
    block, names = slot_mihomo.normalize_and_extract_proxy_names(n_yaml)
    if len(names) != 1:
        raise ValueError("机场直连模式每次只能锁定单个固定节点，禁止导入多节点自动切换组")
    return _dedent_norm_block(block)


def _public_nodes_meta(nodes: list[dict], lat_map: dict[str, int] | None = None) -> list[dict]:
    lats = lat_map or {}
    return [
        {
            "name": n["name"],
            "type": n["type"],
            "port": int(n["port"]),
            "region_code": n.get("region_code", "OTHER"),
            "region_label": n.get("region_label", "其他"),
            "latency_ms": lats.get(n["name"], n.get("latency_ms")),
        }
        for n in nodes
    ]


class SubscriptionStore:
    """Thread-safe encrypted Clash subscription & relay node store (`subscriptions.json`)."""

    def __init__(self, path: str = config.SUBSCRIPTIONS_JSON):
        self.path = path
        self._items: list[dict] = []
        self.reload()

    def reload(self) -> list[dict]:
        with _SUB_LOCK:
            if not os.path.exists(self.path):
                self._items = []
                return []
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, list):
                raise ValueError("subscriptions.json 格式损坏")
            self._items = data
            return list(self._items)

    def _commit(self, items: list[dict]) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = f"{self.path}.{uuid.uuid4().hex}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)
        self._items = items

    def list_subs(self) -> list[dict]:
        self.reload()
        return [
            {
                "id": it["id"],
                "name": it["name"],
                "source_type": it.get("source_type", "url"),
                "node_count": int(it.get("node_count") or 0),
                "userinfo": it.get("userinfo") or {},
                "updated_at": it.get("updated_at", ""),
                "active": bool(it.get("active")),
                "nodes_meta": it.get("nodes_meta") or [],
            }
            for it in self._items
        ]

    def get_raw(self, sub_id: str) -> dict | None:
        sid = str(sub_id or "").strip()
        self.reload()
        for it in self._items:
            if it.get("id") == sid:
                return dict(it)
        return None

    def add_subscription(
        self,
        *,
        name: str,
        url: str = "",
        raw_yaml: str = "",
        allow_loopback: bool = False,
    ) -> dict:
        clean_name = str(name or "").strip()[:48]
        if not clean_name:
            raise ValueError("请输入订阅名称（例如 常用中转订阅）")
        url_clean = str(url or "").strip()
        yaml_clean = str(raw_yaml or "").strip()
        if not url_clean and not yaml_clean:
            raise ValueError("请填写订阅链接或直接粘贴 Clash 节点 YAML")

        if url_clean:
            fetched = fetch_subscription_url(url_clean, allow_loopback=allow_loopback)
            nodes = fetched["nodes"]
            userinfo = fetched["userinfo"]
            source_type = "url"
        else:
            nodes = parse_clash_proxies_yaml(yaml_clean)
            userinfo = {}
            source_type = "yaml"

        sid = f"sub-{uuid.uuid4().hex[:8]}"
        url_enc = secret_store.encrypt_secret(url_clean, key_hint=f"sub:{sid}:url") if url_clean else ""
        nodes_enc = secret_store.encrypt_secret(json.dumps(nodes, ensure_ascii=False), key_hint=f"sub:{sid}:nodes")

        with _SUB_LOCK:
            current = list(self._items)
            is_first = len(current) == 0
            rec = {
                "id": sid,
                "name": clean_name,
                "source_type": source_type,
                "url_enc": url_enc,
                "nodes_enc": nodes_enc,
                "node_count": len(nodes),
                "userinfo": userinfo,
                "updated_at": time.strftime("%Y-%m-%d %H:%M"),
                "active": is_first,
                "nodes_meta": _public_nodes_meta(nodes),
            }
            self._commit([*current, rec])
        return self.list_subs()[-1]

    def refresh_subscription(self, sub_id: str, *, allow_loopback: bool = False) -> dict:
        raw_rec = self.get_raw(sub_id)
        if not raw_rec:
            raise ValueError("未找到该订阅")
        if raw_rec.get("source_type") != "url" or not raw_rec.get("url_enc"):
            raise ValueError("手动粘贴的 YAML 订阅不支持在线拉取更新，请重新粘贴或删除重建")
        url = secret_store.decrypt_secret(raw_rec["url_enc"])
        fetched = fetch_subscription_url(url, allow_loopback=allow_loopback)
        nodes = fetched["nodes"]
        nodes_enc = secret_store.encrypt_secret(json.dumps(nodes, ensure_ascii=False), key_hint=f"sub:{sub_id}:nodes")
        prev_lats = {m["name"]: m.get("latency_ms") for m in (raw_rec.get("nodes_meta") or []) if m.get("latency_ms") is not None}

        with _SUB_LOCK:
            new_items = []
            for it in self._items:
                if it.get("id") == sub_id:
                    updated = dict(it)
                    updated["nodes_enc"] = nodes_enc
                    updated["node_count"] = len(nodes)
                    updated["userinfo"] = fetched["userinfo"] or it.get("userinfo") or {}
                    updated["updated_at"] = time.strftime("%Y-%m-%d %H:%M")
                    updated["nodes_meta"] = _public_nodes_meta(nodes, prev_lats)
                    new_items.append(updated)
                else:
                    new_items.append(it)
            self._commit(new_items)
        return next(x for x in self.list_subs() if x["id"] == sub_id)

    def decrypt_nodes(self, sub_id: str) -> list[dict]:
        raw_rec = self.get_raw(sub_id)
        if not raw_rec or not raw_rec.get("nodes_enc"):
            raise ValueError("未找到订阅节点数据")
        data = json.loads(secret_store.decrypt_secret(raw_rec["nodes_enc"]))
        return data if isinstance(data, list) else []

    def get_node_raw_yaml(self, sub_id: str, node_name: str) -> str:
        nodes = self.decrypt_nodes(sub_id)
        for n in nodes:
            if n.get("name") == node_name:
                return str(n.get("raw_yaml") or "")
        raise ValueError(f"订阅中未找到节点: {node_name}")

    def test_subscription_latencies(self, sub_id: str, timeout: float = 2.5, *, allow_loopback: bool = False) -> dict:
        nodes = self.decrypt_nodes(sub_id)
        lat_map = test_nodes_latency(nodes, timeout=timeout, allow_loopback=allow_loopback)
        with _SUB_LOCK:
            self.reload()
            new_items = []
            for it in self._items:
                if it.get("id") == sub_id:
                    updated = dict(it)
                    cur_meta = updated.get("nodes_meta") or []
                    if cur_meta:
                        merged = []
                        for m in cur_meta:
                            nm = m.get("name")
                            merged.append({**m, "latency_ms": lat_map[nm]} if nm in lat_map else dict(m))
                        updated["nodes_meta"] = merged
                    else:
                        updated["nodes_meta"] = _public_nodes_meta(nodes, lat_map)
                    new_items.append(updated)
                else:
                    new_items.append(it)
            self._commit(new_items)
        return {"ok": True, "sub_id": sub_id, "latencies": lat_map, "tested": len(lat_map)}

    def set_active(self, sub_id: str) -> bool:
        sid = str(sub_id or "").strip()
        with _SUB_LOCK:
            if not any(it.get("id") == sid for it in self._items):
                return False
            new_items = [{**it, "active": (it.get("id") == sid)} for it in self._items]
            self._commit(new_items)
            return True

    def remove(self, sub_id: str) -> bool:
        sid = str(sub_id or "").strip()
        with _SUB_LOCK:
            new_items = [it for it in self._items if it.get("id") != sid]
            if len(new_items) == len(self._items):
                return False
            if new_items and not any(it.get("active") for it in new_items):
                new_items[0] = {**new_items[0], "active": True}
            self._commit(new_items)
            return True
