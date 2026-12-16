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
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import secret_store
import slot_mihomo

_SUB_LOCK = threading.Lock()
MAX_SUB_BYTES = 4 * 1024 * 1024

_REGION_RULES = (
    ("US", "美国", ("美国", "美西", "美东", "洛杉矶", "圣何塞", "硅谷", "西雅图", "纽约", "达拉斯", "芝加哥", "凤凰城", "usa", "united states", "us-", " us ", "🇺🇸")),
    ("SG", "新加坡", ("新加坡", "狮城", "singapore", "sg-", " sg ", "🇸🇬")),
    ("JP", "日本", ("日本", "东京", "大阪", "japan", "tokyo", "osaka", "jp-", " jp ", "🇯🇵")),
    ("HK", "香港", ("香港", "hong kong", "hongkong", "hk-", " hk ", "🇭🇰")),
    ("TW", "台湾", ("台湾", "台北", "彰化", "taiwan", "taipei", "tw-", " tw ", "🇹🇼")),
    ("UK", "英国", ("英国", "伦敦", "united kingdom", "london", "uk-", " uk ", "🇬🇧")),
    ("KR", "韩国", ("韩国", "首尔", "korea", "seoul", "kr-", " kr ", "🇰🇷")),
    ("DE", "德国", ("德国", "法兰克福", "germany", "frankfurt", "de-", " de ", "🇩🇪")),
    ("CA", "加拿大", ("加拿大", "温哥华", "多伦多", "canada", "ca-", " ca ", "🇨🇦")),
    ("AU", "澳大利亚", ("澳洲", "澳大利亚", "悉尼", "australia", "sydney", "au-", " au ", "🇦🇺")),
    ("NL", "荷兰", ("荷兰", "阿姆斯特丹", "netherlands", "nl-", " nl ", "🇳🇱")),
    ("FR", "法国", ("法国", "巴黎", "france", "paris", "fr-", " fr ", "🇫🇷")),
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


def _extract_field_from_inline(line: str, key: str) -> str:
    m = re.search(rf"(?:^-\s*\{{|,\s*)\b{re.escape(key)}\s*:\s*(?:\"([^\"]+)\"|'([^']+)'|([^,}}\s][^,}}]*?))\s*(?:,|}})", line)
    if not m:
        return ""
    return (m.group(1) or m.group(2) or m.group(3) or "").strip()


def _extract_field_from_block(block_lines: list[str], key: str) -> str:
    pat = re.compile(rf"^\s*(?:-\s+)?{re.escape(key)}\s*:\s*(?:\"([^\"]+)\"|'([^']+)'|([^#\n]+?))\s*(?:#.*)?$")
    for ln in block_lines:
        # Only inspect top-level keys of the proxy item (indent <= 4)
        indent = len(ln) - len(ln.lstrip(" "))
        if indent > 4:
            continue
        m = pat.match(ln)
        if m:
            return (m.group(1) or m.group(2) or m.group(3) or "").strip()
    return ""


def _maybe_decode_base64_yaml(text: str) -> str:
    s = text.strip()
    if not s or "proxies:" in s or s.startswith("- "):
        return text
    if "\n" not in s and len(s) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", s):
        try:
            pad = "=" * ((4 - len(s) % 4) % 4)
            decoded = base64.b64decode(s + pad).decode("utf-8", errors="ignore")
            if "proxies:" in decoded or decoded.lstrip().startswith("- "):
                return decoded
        except Exception:
            pass
    return text


def parse_clash_proxies_yaml(yaml_text: str) -> list[dict]:
    """Extract individual proxy entries verbatim from a Clash/Mihomo YAML config or proxies snippet."""
    if not isinstance(yaml_text, str) or not yaml_text.strip():
        raise ValueError("订阅内容为空")
    text = _maybe_decode_base64_yaml(yaml_text).replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")

    # Locate `proxies:` section if present; otherwise treat input as a raw `- ...` proxy list
    start_idx = 0
    found_proxies_hdr = False
    for idx, ln in enumerate(lines):
        if re.match(r"^\s*proxies\s*:\s*(?:#.*)?$", ln, re.IGNORECASE):
            start_idx = idx + 1
            found_proxies_hdr = True
            break

    section_lines: list[str] = []
    for ln in lines[start_idx:]:
        if found_proxies_hdr and ln and not ln[0].isspace() and not ln.lstrip().startswith("#") and not ln.lstrip().startswith("-"):
            # Reached next top-level YAML key (e.g. proxy-groups:, rules:)
            break
        if (not found_proxies_hdr) and re.match(r"^(?:proxy-groups|rules|rule-providers|proxy-providers)\s*:", ln, re.IGNORECASE):
            break
        section_lines.append(ln)

    non_empty = [ln for ln in section_lines if ln.strip() and not ln.strip().startswith("#")]
    dash_indents = [len(ln) - len(ln.lstrip(" ")) for ln in non_empty if ln.lstrip(" ").startswith("-")]
    if not dash_indents:
        raise ValueError("未能在配置中解析出 Clash 节点列表（请确认提供的是 Clash / Mihomo 格式订阅或 YAML）")
    item_indent = min(dash_indents)

    # Split into individual proxy chunks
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

    nodes: list[dict] = []
    seen_names: set[str] = set()
    for ch in chunks:
        first = ch[0].strip()
        if len(ch) == 1 and "{" in first and "}" in first:
            name = _extract_field_from_inline(first, "name")
            ptype = _extract_field_from_inline(first, "type").lower()
            server = _extract_field_from_inline(first, "server")
            port_s = _extract_field_from_inline(first, "port")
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
        rc, rl = infer_region_from_name(name)
        nodes.append({
            "name": name,
            "type": ptype,
            "server": server,
            "port": port,
            "region_code": rc,
            "region_label": rl,
            "raw_yaml": "\n".join(ch),
        })

    if not nodes:
        raise ValueError("未能解析出有效代理节点（缺少 name / type / server / port 字段）")
    return nodes


def _validate_sub_url(url: str, *, allow_loopback: bool = False) -> str:
    clean = str(url or "").strip()
    if not clean or len(clean) > 2048 or any(ord(c) < 32 for c in clean):
        raise ValueError("请输入有效的 http:// 或 https:// 订阅链接")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("订阅链接仅支持 http:// 或 https:// 协议")
    host = parsed.hostname.lower()
    if not allow_loopback:
        if host in ("localhost",) or host.endswith(".localhost"):
            raise ValueError("禁止导入本机回环地址作为订阅源")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                raise ValueError("禁止导入私网/回环 IP 作为订阅源")
        except ValueError as exc:
            if "禁止" in str(exc):
                raise
    return clean


def fetch_subscription_url(url: str, timeout: float = 15.0, *, allow_loopback: bool = False) -> dict:
    clean_url = _validate_sub_url(url, allow_loopback=allow_loopback)

    class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            _validate_sub_url(newurl, allow_loopback=allow_loopback)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    req = urllib.request.Request(
        clean_url,
        headers={
            "User-Agent": "clash.meta/v1.18.0",
            "Accept": "text/yaml, text/plain, */*",
        },
    )
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_SUB_BYTES + 1)
        if len(raw) > MAX_SUB_BYTES:
            raise ValueError("订阅文件超过 4MB 大小限制")
        userinfo = parse_subscription_userinfo(resp.headers.get("Subscription-Userinfo", ""))
        text = raw.decode("utf-8", errors="replace")
    nodes = parse_clash_proxies_yaml(text)
    return {"ok": True, "url": clean_url, "userinfo": userinfo, "nodes": nodes}


def test_nodes_latency(nodes: list[dict], max_workers: int = 12, timeout: float = 2.5) -> dict[str, int]:
    """Measure concurrent TCP handshake latency (ms) to each node's server:port (-1 on timeout/error)."""
    if not nodes:
        return {}

    def _probe(n: dict) -> tuple[str, int]:
        name = str(n.get("name") or "")
        host = str(n.get("server") or "")
        port = int(n.get("port") or 0)
        if not host or port < 1 or port > 65535:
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
    if re.search(r"\bdialer-proxy\s*:", r_yaml):
        raise ValueError("所选前置中转节点自带 dialer-proxy 依赖，请换选单跳常规中转节点")
    if not res_raw:
        raise ValueError("请填写静态住宅落地代理（如 IP:端口:用户名:密码 或单节点 YAML）")

    # Normalize relay block cleanly before chaining
    r_norm, r_names = slot_mihomo.normalize_and_extract_proxy_names(r_yaml)
    r_clean = _dedent_norm_block(r_norm)
    r_actual_name = r_names[0] if r_names else r_name

    # Convert residential shorthand or single-node YAML and force dialer-proxy -> r_actual_name
    if "\n" not in res_raw and not res_raw.lstrip().startswith("-") and not re.match(r"^\s*proxies\s*:", res_raw, re.IGNORECASE):
        parsed = config.parse_upstream_proxy(res_raw.strip())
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
        res_block, _ = slot_mihomo.normalize_and_extract_proxy_names(res_raw)
        lines = _dedent_norm_block(res_block).splitlines()
        dp_val = f"dialer-proxy: {_yaml_quote(r_actual_name)}"
        if len(lines) == 1 and lines[0].rstrip().endswith("}"):
            if re.search(r"\bdialer-proxy\s*:", lines[0]):
                lines[0] = re.sub(
                    r"\bdialer-proxy\s*:\s*(?:\"[^\"]*\"|'[^']*'|[^,}\n#]+)",
                    dp_val,
                    lines[0],
                    count=1,
                )
            else:
                lines[0] = lines[0].rstrip()[:-1] + f", {dp_val}" + "}"
        else:
            replaced = False
            new_lines: list[str] = []
            for ln in lines:
                if re.match(r"^\s*dialer-proxy\s*:", ln):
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
    if re.search(r"\bdialer-proxy\s*:", n_yaml):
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

    def test_subscription_latencies(self, sub_id: str, timeout: float = 2.5) -> dict:
        nodes = self.decrypt_nodes(sub_id)
        lat_map = test_nodes_latency(nodes, timeout=timeout)
        with _SUB_LOCK:
            new_items = []
            for it in self._items:
                if it.get("id") == sub_id:
                    updated = dict(it)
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
