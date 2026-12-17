"""Hardened per-slot local HTTP/SOCKS5 proxy bridge (127.0.0.1:<slot_port>).

Zero third-party dependencies — works out-of-the-box on Windows and macOS:
  - request_queue_size = 128 for parallel Electron bursts.
  - Dual-thread half-close relay (SHUT_WR) to prevent SSE stream resets.
  - Built-in 403 block on downloads.claude.ai and private/loopback/IPv6 targets.
  - Instant socket severing on emergency Fail-Closed shutdown.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import slot_mihomo

DOWNLOADS_CLAUDE_SUFFIXES = ("downloads.claude.ai",)
ALWAYS_BLOCKED_DOMAIN_SUFFIXES = slot_mihomo.DOMESTIC_DOH_SUFFIXES
BLOCKED_DOMAIN_SUFFIXES = DOWNLOADS_CLAUDE_SUFFIXES + ALWAYS_BLOCKED_DOMAIN_SUFFIXES


def _try_parse_any_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse canonical AND non-canonical IPv4 forms (127.1, 0177.0.0.1, 0x7f000001, 2130706433)."""
    try:
        return ipaddress.IPv4Address(host)
    except ValueError:
        pass
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(p for p in parts):
        nums: list[int] = []
        valid_num = True
        for p in parts:
            try:
                if p.startswith(("0x", "0X")):
                    v = int(p, 16)
                elif len(p) > 1 and p.startswith("0") and all(c in "01234567" for c in p):
                    v = int(p, 8)
                elif p.isdigit():
                    v = int(p, 10)
                else:
                    valid_num = False
                    break
                if v < 0:
                    valid_num = False
                    break
                nums.append(v)
            except ValueError:
                valid_num = False
                break
        if valid_num:
            try:
                if len(nums) == 1 and nums[0] <= 0xFFFFFFFF:
                    return ipaddress.IPv4Address(nums[0])
                if len(nums) == 2 and nums[0] <= 0xFF and nums[1] <= 0xFFFFFF:
                    return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
                if len(nums) == 3 and nums[0] <= 0xFF and nums[1] <= 0xFF and nums[2] <= 0xFFFF:
                    return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
                if len(nums) == 4 and all(x <= 0xFF for x in nums):
                    return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
            except ValueError:
                pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except OSError:
        return None


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("上游连接意外关闭")
        buf.extend(chunk)
    return bytes(buf)


def _recv_http_header(sock: socket.socket, max_bytes: int = 32768) -> tuple[bytes, bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("HTTP 请求头过大")
    idx = buf.find(b"\r\n\r\n")
    if idx == -1:
        return bytes(buf), b""
    return bytes(buf[: idx + 4]), bytes(buf[idx + 4 :])


def is_target_blocked(
    host: str,
    allow_loopback_targets: bool = False,
    allow_downloads_claude: bool = False,
) -> tuple[bool, str]:
    raw_h = str(host or "")
    if any(ord(c) <= 32 or ord(c) == 127 for c in raw_h.strip()):
        return True, "InvalidTargetChars"
    h = raw_h.strip().lower().rstrip(".")
    if not h:
        return True, "EmptyTarget"
    if h.startswith("[") or ":" in h:
        return True, "IPv6TargetBlocked"
    for suffix in ALWAYS_BLOCKED_DOMAIN_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return True, f"BlockedDomain:{suffix}"
    if not allow_downloads_claude:
        for suffix in DOWNLOADS_CLAUDE_SUFFIXES:
            if h == suffix or h.endswith("." + suffix):
                return True, f"BlockedDomain:{suffix}"
    if h == "localhost" or h.endswith(".localhost"):
        return (False, "") if allow_loopback_targets else (True, "LoopbackBlocked")
    ip = _try_parse_any_ipv4(h)
    if ip is not None:
        if ip.is_loopback and allow_loopback_targets:
            return False, ""
        if not config.is_public_ipv4(str(ip)):
            return True, "PrivateOrReservedIPBlocked"
    return False, ""


def _dial_upstream_socks5(upstream: dict, target_host: str, target_port: int, timeout: float = 12.0) -> socket.socket:
    sock = socket.create_connection((upstream["host"], int(upstream["port"])), timeout=timeout)
    try:
        user = upstream.get("username") or ""
        pwd = upstream.get("password") or ""
        sock.sendall(b"\x05\x02\x00\x02" if user else b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2)
        if ver != 5 or method == 0xFF:
            raise ConnectionError("SOCKS5 代理不支持协商的认证方式")
        if method == 0x02:
            ub, pb = user.encode("utf-8"), pwd.encode("utf-8")
            if len(ub) > 255 or len(pb) > 255:
                raise ValueError("SOCKS5 凭据超长")
            sock.sendall(bytes([1, len(ub)]) + ub + bytes([len(pb)]) + pb)
            aver, status = _recv_exact(sock, 2)
            if aver != 1 or status != 0:
                raise PermissionError("SOCKS5 上游代理认证失败")
        elif method != 0x00:
            raise ConnectionError(f"SOCKS5 未知认证方式: {method}")

        try:
            addr_part = b"\x01" + ipaddress.IPv4Address(target_host).packed
        except ValueError:
            hb = target_host.encode("idna")
            if len(hb) > 255:
                raise ValueError("目标域名过长")
            addr_part = b"\x03" + bytes([len(hb)]) + hb

        sock.sendall(b"\x05\x01\x00" + addr_part + struct.pack("!H", int(target_port)))
        hdr = _recv_exact(sock, 4)
        if hdr[0] != 5 or hdr[1] != 0:
            raise ConnectionError(f"SOCKS5 CONNECT 被拒绝 (REP=0x{hdr[1]:02x})")
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(sock, 6)
        elif atyp == 3:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln + 2)
        elif atyp == 4:
            _recv_exact(sock, 18)
        else:
            raise ConnectionError(f"SOCKS5 无效地址类型: {atyp}")
        return sock
    except Exception:
        sock.close()
        raise


def _dial_upstream_http_connect(upstream: dict, target_host: str, target_port: int, timeout: float = 12.0) -> tuple[socket.socket, bytes]:
    sock = socket.create_connection((upstream["host"], int(upstream["port"])), timeout=timeout)
    try:
        authority = f"{target_host}:{int(target_port)}"
        lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}", "Proxy-Connection: Keep-Alive"]
        user = upstream.get("username") or ""
        pwd = upstream.get("password") or ""
        if user:
            token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        resp_hdr, leftover = _recv_http_header(sock)
        first = resp_hdr.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = first.split(" ", 2)
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if code == 407:
            raise PermissionError("上游 HTTP 代理认证失败 (407)")
        if code != 200:
            raise ConnectionError(f"上游 HTTP 代理拒绝 CONNECT: {first}")
        return sock, leftover
    except Exception:
        sock.close()
        raise


class _ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        srv: SlotProxyServer = self.server  # type: ignore[assignment]
        client: socket.socket = self.request
        client.settimeout(20.0)
        upstream_sock: socket.socket | None = None
        srv.register_socket(client)
        try:
            hdr_bytes, body_prefix = _recv_http_header(client)
            if not hdr_bytes:
                return
            lines = hdr_bytes.decode("latin-1", errors="replace").split("\r\n")
            req_line = lines[0].split(" ")
            if len(req_line) < 3:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return
            method, target, version = req_line[0].upper(), req_line[1], req_line[2]
            if any(c in target for c in ("\r", "\n", "\x00")) or any(c in version for c in ("\r", "\n", "\x00")):
                client.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                return

            if method == "CONNECT":
                host, port = self._parse_host_port(target, 443)
                blocked, reason = is_target_blocked(host, srv.allow_loopback_targets, srv.allow_downloads_claude)
                if not host or blocked:
                    srv.record_route_hit(host or target, port, "REJECT", reason or "Blocked")
                    client.sendall(f"HTTP/1.1 403 Forbidden\r\nX-SBClaude-Blocked: {reason}\r\nConnection: close\r\n\r\n".encode("latin-1"))
                    return
                upstream_sock, leftover = srv.dial_target(host, port)
                srv.register_socket(upstream_sock)
                srv.record_route_hit(host, port, "CLAUDE-DEDICATED" if slot_mihomo.is_claude_domain(host) else "SLOT-PROXY", "Built-in Bridge")
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if leftover:
                    client.sendall(leftover)
                if body_prefix:
                    upstream_sock.sendall(body_prefix)
                self._relay_half_close(client, upstream_sock, srv.stop_event)
            else:
                parsed = urllib.parse.urlsplit(target)
                host = parsed.hostname or ""
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                blocked, reason = is_target_blocked(host, srv.allow_loopback_targets, srv.allow_downloads_claude)
                if not host or blocked:
                    srv.record_route_hit(host or target, port, "REJECT", reason or "Blocked")
                    client.sendall(f"HTTP/1.1 403 Forbidden\r\nX-SBClaude-Blocked: {reason}\r\nConnection: close\r\n\r\n".encode("latin-1"))
                    return
                srv.record_route_hit(host, port, "CLAUDE-DEDICATED" if slot_mihomo.is_claude_domain(host) else "SLOT-PROXY", "Built-in Bridge")
                if srv.upstream["scheme"] == "http":
                    upstream_sock = socket.create_connection((srv.upstream["host"], int(srv.upstream["port"])), timeout=12.0)
                    srv.register_socket(upstream_sock)
                    out_lines = [f"{method} {target} {version}"]
                    for ln in lines[1:]:
                        if not ln or ln.lower().startswith(("proxy-authorization:", "proxy-connection:", "connection:", "keep-alive:")):
                            continue
                        out_lines.append(ln)
                    user, pwd = srv.upstream.get("username") or "", srv.upstream.get("password") or ""
                    if user:
                        token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
                        out_lines.append(f"Proxy-Authorization: Basic {token}")
                    out_lines.append("Connection: close")
                    upstream_sock.sendall(("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1"))
                    if body_prefix:
                        upstream_sock.sendall(body_prefix)
                    self._relay_half_close(client, upstream_sock, srv.stop_event)
                else:
                    upstream_sock, leftover = srv.dial_target(host, port)
                    srv.register_socket(upstream_sock)
                    rel_path = parsed.path or "/"
                    if parsed.query:
                        rel_path += "?" + parsed.query
                    out_lines = [f"{method} {rel_path} {version}"]
                    has_host = False
                    for ln in lines[1:]:
                        if not ln or ln.lower().startswith(("proxy-", "connection:", "keep-alive:")):
                            continue
                        if ln.lower().startswith("host:"):
                            has_host = True
                        out_lines.append(ln)
                    if not has_host:
                        out_lines.append(f"Host: {host if port == 80 else f'{host}:{port}'}")
                    out_lines.append("Connection: close")
                    upstream_sock.sendall(("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1"))
                    if body_prefix:
                        upstream_sock.sendall(body_prefix)
                    if leftover:
                        client.sendall(leftover)
                    self._relay_half_close(client, upstream_sock, srv.stop_event)
        except Exception as exc:
            srv.notify_upstream_error(str(exc))
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
        finally:
            if upstream_sock is not None:
                srv.unregister_and_close(upstream_sock)
            srv.unregister_and_close(client)

    @staticmethod
    def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
        if authority.startswith("["):
            return "", 0
        if ":" in authority:
            h, p = authority.rsplit(":", 1)
            if p.isdigit() and 1 <= int(p) <= 65535:
                return h.strip(), int(p)
            return "", 0
        return authority.strip(), default_port

    @staticmethod
    def _relay_half_close(client: socket.socket, upstream: socket.socket, stop_event: threading.Event) -> None:
        for s in (client, upstream):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
        client.settimeout(1.0)
        upstream.settimeout(1.0)

        def _pump(src: socket.socket, dst: socket.socket) -> None:
            last_active = time.monotonic()
            try:
                while not stop_event.is_set():
                    try:
                        data = src.recv(65536)
                    except socket.timeout:
                        if time.monotonic() - last_active > 300.0:
                            break
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    last_active = time.monotonic()
                    try:
                        dst.sendall(data)
                    except OSError:
                        break
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t_up = threading.Thread(target=_pump, args=(client, upstream), daemon=True)
        t_up.start()
        try:
            _pump(upstream, client)
        finally:
            t_up.join(timeout=3.0)


class SlotProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        listen_port: int,
        upstream: dict,
        bind_host: str = "127.0.0.1",
        *,
        allow_loopback_targets: bool = False,
        allow_downloads_claude: bool = False,
        on_upstream_error=None,
        route_hits_path: str = "",
    ):
        self.upstream = dict(upstream)
        self.allow_loopback_targets = bool(allow_loopback_targets)
        self.allow_downloads_claude = bool(allow_downloads_claude)
        self._on_upstream_error = on_upstream_error
        self.route_hits_path = route_hits_path
        self._hits_lock = threading.Lock()
        self._hits_ring: list[str] = []
        self.stop_event = threading.Event()
        self._active_lock = threading.Lock()
        self._active_sockets: set[socket.socket] = set()
        super().__init__((bind_host, int(listen_port)), _ProxyHandler)

    def record_route_hit(self, host: str, port: int, target: str, rule: str) -> None:
        if not self.route_hits_path:
            return
        entry = {
            "at": time.strftime("%H:%M:%S"),
            "host": str(host or ""),
            "port": int(port or 0),
            "target": target,
            "rule": rule,
            "blocked": target == "REJECT",
            "is_claude": slot_mihomo.is_claude_domain(host),
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._hits_lock:
            self._hits_ring.append(line)
            if len(self._hits_ring) > 160:
                self._hits_ring = self._hits_ring[-160:]
            try:
                os.makedirs(os.path.dirname(self.route_hits_path), exist_ok=True)
                with open(self.route_hits_path, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
                if os.path.getsize(self.route_hits_path) > 65536:
                    with open(self.route_hits_path, "w", encoding="utf-8") as f:
                        f.write("\n".join(self._hits_ring) + "\n")
            except OSError:
                pass

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    def notify_upstream_error(self, detail: str) -> None:
        if self._on_upstream_error is not None:
            try:
                self._on_upstream_error(detail)
            except Exception:
                pass

    def register_socket(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_sockets.add(sock)

    def unregister_and_close(self, sock: socket.socket) -> None:
        with self._active_lock:
            self._active_sockets.discard(sock)
        for fn in (lambda: sock.shutdown(socket.SHUT_RDWR), sock.close):
            try:
                fn()
            except OSError:
                pass

    def dial_target(self, host: str, port: int) -> tuple[socket.socket, bytes]:
        if self.upstream["scheme"] == "socks5":
            return _dial_upstream_socks5(self.upstream, host, port), b""
        if self.upstream["scheme"] == "http":
            return _dial_upstream_http_connect(self.upstream, host, port)
        raise ValueError(f"不支持的上游代理协议: {self.upstream['scheme']}")

    def shutdown_and_sever(self) -> None:
        self.stop_event.set()
        for fn in (self.shutdown, self.server_close):
            try:
                fn()
            except Exception:
                pass
        with self._active_lock:
            live = list(self._active_sockets)
            self._active_sockets.clear()
        for s in live:
            for fn in (lambda x=s: x.shutdown(socket.SHUT_RDWR), s.close):
                try:
                    fn()
                except OSError:
                    pass
