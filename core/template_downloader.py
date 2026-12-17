"""Cross-platform official Claude Desktop & paid Claude Code CLI downloader.

Downloads directly from official Anthropic distribution endpoints via a slot's
isolated proxy, verifies cryptographic hashes (SHA-1 / SHA-256) and official
code signatures (Authenticode on Windows / codesign on macOS), and unpacks
portably into desktop-template/ and cli-template/ without running installers.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import platform_util
import slot_guard
import slot_mihomo
from slot_proxy import SlotProxyServer

WIN_DESKTOP_BASE_URL = "https://downloads.claude.ai/releases/win32/x64/"
MAC_DESKTOP_RELEASES_JSON = "https://downloads.claude.ai/releases/darwin/universal/RELEASES.json"
OFFICIAL_CLI_INSTALL_PS1 = "https://claude.ai/install.ps1"
TEMPLATE_DIR = config.DEFAULT_DESKTOP_SOURCE
CLI_TEMPLATE_DIR = config.DEFAULT_CLI_SOURCE
META_FILE = "template-meta.json"
CLI_META_FILE = "cli-meta.json"
SKIP_EXTRACT_FILES = frozenset({"squirrel.exe"})
ALLOWED_CLI_BUCKET_PREFIXES = (
    "https://storage.googleapis.com/",
    "https://downloads.claude.ai/",
)


def get_template_info(template_dir: str = TEMPLATE_DIR) -> dict:
    if platform_util.IS_WINDOWS:
        ready = os.path.isfile(os.path.join(template_dir, "claude-core.exe"))
    else:
        ready = os.path.isdir(os.path.join(template_dir, "Claude.app"))
    meta = {}
    meta_path = os.path.join(template_dir, META_FILE)
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                meta = loaded
        except Exception:
            pass
    return {
        "ready": ready,
        "path": template_dir,
        "version": str(meta.get("version") or ""),
        "installed_at": str(meta.get("installed_at") or ""),
        "sha1": str(meta.get("sha1") or ""),
    }


def get_cli_template_info(cli_dir: str = CLI_TEMPLATE_DIR) -> dict:
    fname = "claude-cli-core.exe" if platform_util.IS_WINDOWS else "claude-cli-core"
    core = os.path.join(cli_dir, fname)
    ready = os.path.isfile(core)
    meta = {}
    meta_path = os.path.join(cli_dir, CLI_META_FILE)
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                meta = loaded
        except Exception:
            pass
    return {
        "ready": ready,
        "path": cli_dir,
        "exe_path": core,
        "version": str(meta.get("version") or ""),
        "installed_at": str(meta.get("installed_at") or ""),
        "sha256": str(meta.get("sha256") or ""),
    }


def verify_code_signature(target_path: str) -> tuple[bool, str]:
    """Verify official Anthropic signature (Authenticode on Windows, codesign on macOS)."""
    if platform_util.IS_WINDOWS:
        safe_path = target_path.replace("'", "''")
        ps = (
            f"$s = Get-AuthenticodeSignature -LiteralPath '{safe_path}'; "
            "Write-Output ($s.Status.ToString() + '|' + ($s.SignerCertificate.Subject))"
        )
        res = platform_util.run_quiet(["powershell.exe", "-NoProfile", "-Command", ps], timeout=20)
        out = (res.stdout or "").strip()
        trusted_win = any(
            pat in out
            for pat in ("CN=Anthropic, PBC", 'CN="Anthropic, PBC"', "O=Anthropic, PBC", 'O="Anthropic, PBC"')
        )
        return (out.startswith("Valid|") and trusted_win), out

    if platform_util.IS_MACOS:
        v_res = platform_util.run_quiet(["codesign", "--verify", "--deep", "--strict", target_path], timeout=20)
        if v_res.returncode != 0:
            v_out = (v_res.stdout + "\n" + v_res.stderr).strip()
            return False, f"codesign verify failed: {v_out[:200]}"
        d_res = platform_util.run_quiet(["codesign", "-dv", "--verbose=4", target_path], timeout=20)
        out = (d_res.stdout + "\n" + d_res.stderr).strip()
        trusted_apple = (
            ("Authority=Developer ID Application: Anthropic" in out)
            or ("TeamIdentifier=Q6L2SF6Y3L" in out)
        )
        return (d_res.returncode == 0 and trusted_apple), out[:220]

    return False, "Unsupported OS for code signature verification"


def parse_releases_text(raw: str) -> dict:
    entries: list[tuple[str, str, str, int]] = []
    for line in raw.splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[1].endswith("-full.nupkg"):
            sha1, fname, size_s = parts[0].upper(), parts[1], parts[2]
            m = re.search(r"AnthropicClaude-([0-9.]+)-full\.nupkg", fname)
            if m and size_s.isdigit():
                entries.append((m.group(1), sha1, fname, int(size_s)))
    if not entries:
        raise RuntimeError("未能从官方 RELEASES 清单解析出完整安装包信息")
    ver, sha1, fname, size = entries[-1]
    return {"version": ver, "sha1": sha1, "filename": fname, "size": size}


def parse_cli_bucket_from_install_ps1(ps1_text: str) -> str:
    m = re.search(r'\$GCS_BUCKET\s*=\s*["\'](https://[^"\']+)["\']', ps1_text)
    if not m:
        m = re.search(r'(https://(?:storage\.googleapis\.com|downloads\.claude\.ai)/[A-Za-z0-9._/-]*claude-code[A-Za-z0-9._/-]*)', ps1_text)
    if not m:
        raise RuntimeError("未能从官方 install.ps1 解析出 Claude Code 分发源")
    url = m.group(1).rstrip("/")
    if not any(url.startswith(pref) for pref in ALLOWED_CLI_BUCKET_PREFIXES):
        raise RuntimeError(f"非官方受信任分发源: {url}")
    return url


def _http_get_via_local_proxy(
    local_port: int,
    url: str,
    *,
    timeout: float = 30.0,
    ssl_context: ssl.SSLContext | None = None,
    stream_to_path: str | None = None,
    hash_alg: str = "sha1",
    progress_cb=None,
    max_redirects: int = 5,
) -> tuple[bytes, str, int]:
    cur_url = url
    orig_scheme = urllib.parse.urlsplit(url).scheme.lower()
    for hop in range(max_redirects + 1):
        parsed = urllib.parse.urlsplit(cur_url)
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
                target = rel_path
            elif scheme == "http":
                conn = http.client.HTTPConnection("127.0.0.1", int(local_port), timeout=timeout)
                target = cur_url
            else:
                raise ValueError(f"不支持的下载协议: {scheme}")

            conn.request(
                "GET",
                target,
                headers={
                    "Host": host if port in (80, 443) else f"{host}:{port}",
                    "Connection": "close",
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
                },
            )
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = (resp.getheader("Location") or "").strip()
                resp.read(1024)
                if not loc or hop >= max_redirects:
                    raise RuntimeError(f"下载重定向异常: HTTP {resp.status} ({cur_url})")
                next_url = urllib.parse.urljoin(cur_url, loc)
                next_scheme = urllib.parse.urlsplit(next_url).scheme.lower()
                if orig_scheme == "https" and next_scheme != "https":
                    raise RuntimeError(f"拒绝从 HTTPS 降级重定向至 {next_scheme}")
                cur_url = next_url
                continue
            if resp.status != 200:
                raise RuntimeError(f"下载失败: HTTP {resp.status} ({cur_url})")
            hdr_len = resp.getheader("Content-Length")
            total = int(hdr_len) if hdr_len and hdr_len.isdigit() else 0

            if stream_to_path is None:
                data = resp.read()
                return data, hashlib.new(hash_alg, data).hexdigest().upper(), len(data)

            h = hashlib.new(hash_alg)
            got = 0
            last_emit = 0.0
            with open(stream_to_path, "wb") as fp:
                while True:
                    chunk = resp.read(262144)
                    if not chunk:
                        break
                    fp.write(chunk)
                    h.update(chunk)
                    got += len(chunk)
                    now = time.monotonic()
                    if progress_cb and ((now - last_emit) >= 0.35 or (total > 0 and got >= total)):
                        progress_cb(got, total)
                        last_emit = now
            return b"", h.hexdigest().upper(), got
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    raise RuntimeError(f"下载重定向次数过多 ({url})")


def _safe_extract_nupkg(nupkg_path: str, dest_dir: str) -> str:
    os.makedirs(dest_dir, exist_ok=True)
    prefix = "lib/net45/"
    abs_dest = os.path.abspath(dest_dir)
    with zipfile.ZipFile(nupkg_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.startswith(prefix):
                continue
            rel = info.filename[len(prefix):]
            parts = [p for p in rel.replace("\\", "/").split("/") if p]
            if not parts or any(p in (".", "..") for p in parts):
                raise RuntimeError(f"检测到非法压缩包路径 (Zip-Slip): {info.filename}")
            if len(parts) == 1 and parts[0].lower() in SKIP_EXTRACT_FILES:
                continue
            target = os.path.abspath(os.path.join(abs_dest, *parts))
            if not (target == abs_dest or target.startswith(abs_dest + os.sep)):
                raise RuntimeError(f"检测到越界路径: {info.filename}")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)

    raw_exe = next((os.path.join(abs_dest, fn) for fn in os.listdir(abs_dest) if fn.lower() == "claude.exe"), "")
    if not raw_exe or not os.path.isfile(raw_exe):
        raise RuntimeError("解压后的官方安装包中未找到 claude.exe")
    core_exe = os.path.join(abs_dest, "claude-core.exe")
    os.replace(raw_exe, core_exe)
    return core_exe


def _start_ephemeral_download_proxy(mode: str, upstream_raw: str, external_port: int, work_dir: str, allow_loopback: bool):
    clean_mode = str(mode or "mihomo").strip().lower()
    if clean_mode == "mihomo":
        port = slot_mihomo.pick_ephemeral_port()
        mh = slot_mihomo.ManagedMihomoProcess(port, upstream_raw, os.path.join(work_dir, "mihomo"), allow_downloads_claude=True)
        mh.start(wait_timeout=10.0)
        return port, mh, None, None
    if clean_mode == "bridge":
        parsed = config.parse_upstream_proxy(upstream_raw)
        br = SlotProxyServer(0, parsed, allow_loopback_targets=allow_loopback, allow_downloads_claude=True)
        th = threading.Thread(target=br.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        th.start()
        return br.bound_port, None, br, th
    if clean_mode == "external":
        return config.validate_local_port(external_port), None, None, None
    raise ValueError(f"不支持的下载代理模式: {mode}")


def _stop_ephemeral_download_proxy(mh, br, th) -> None:
    if br is not None:
        br.shutdown_and_sever()
    if th is not None:
        th.join(timeout=2.0)
    if mh is not None:
        mh.stop()


def download_official_template(
    *,
    mode: str,
    upstream_raw: str = "",
    external_port: int = 0,
    template_dir: str = TEMPLATE_DIR,
    base_url: str = WIN_DESKTOP_BASE_URL,
    probe_urls: tuple[str, str] = slot_guard.DEFAULT_PROBES,
    ssl_context: ssl.SSLContext | None = None,
    signature_verifier=verify_code_signature,
    progress_cb=None,
    allow_loopback_targets: bool = False,
    allow_non_public: bool = False,
) -> dict:
    def _emit(stage: str, message: str, percent: int = 0, version: str = "", ok: bool | None = None):
        if progress_cb:
            try:
                progress_cb({"stage": stage, "message": message, "percent": max(0, min(100, int(percent))), "version": version, "ok": ok})
            except Exception:
                pass

    mtx_ok, mtx_handle, mtx_msg = platform_util.acquire_os_mutex(template_dir)
    if not mtx_ok:
        raise RuntimeError(mtx_msg)

    work_tmp = tempfile.TemporaryDirectory(prefix="sbclaude-tpl-", ignore_cleanup_errors=True)
    mh = br = th = None
    stage_extract = ""
    try:
        _emit("proxy", "正在启动临时独立代理并校验出口...", 3)
        local_port, mh, br, th = _start_ephemeral_download_proxy(mode, upstream_raw, external_port, work_tmp.name, allow_loopback_targets)
        probe = slot_guard.probe_exit_ip_via_local_port(local_port, probe_urls=probe_urls, timeout=14.0, ssl_context=ssl_context, allow_non_public=allow_non_public)
        if not probe.get("ok"):
            raise RuntimeError(f"下载前出口校验未通过：{probe.get('error')}")
        exit_ip = probe["ip"]

        if platform_util.IS_MACOS and base_url == WIN_DESKTOP_BASE_URL:
            _emit("manifest", f"出口通过 ({exit_ip})，正在拉取 macOS 官方 RELEASES.json...", 10)
            rel_raw, _, _ = _http_get_via_local_proxy(local_port, MAC_DESKTOP_RELEASES_JSON, timeout=30.0, ssl_context=ssl_context)
            rel_data = json.loads(rel_raw.decode("utf-8", errors="replace"))
            ver = str(rel_data.get("currentRelease") or "")
            releases = rel_data.get("releases") or []
            entry = next((r for r in releases if r.get("version") == ver), releases[-1] if releases else None)
            if not entry or not (entry.get("updateTo") or {}).get("url"):
                raise RuntimeError("未能从 macOS RELEASES.json 解析出官方下载链接")
            dl_url = str(entry["updateTo"]["url"]).strip()
            if not dl_url.startswith("https://downloads.claude.ai/"):
                raise RuntimeError(f"拒绝下载非官方源的 macOS 安装包: {dl_url[:120]}")
            zip_path = os.path.join(work_tmp.name, "Claude-mac.zip")
            _emit("downloading", f"正在下载 macOS 官方 Claude v{ver}...", 18, ver)

            def _mac_dl_prog(got: int, total: int):
                denom = total or 1
                pct = min(82, 18 + int((got / denom) * 64)) if total > 0 else 45
                _emit("downloading", f"正在下载 macOS 官方 v{ver}: {got / 1048576:.1f} MB", pct, ver)

            _, got_sha1, got_size = _http_get_via_local_proxy(
                local_port, dl_url, timeout=180.0, ssl_context=ssl_context, stream_to_path=zip_path, progress_cb=_mac_dl_prog
            )
            # Pre-scan ZIP entries for Zip-Slip traversal before invoking ditto
            with zipfile.ZipFile(zip_path, "r") as zf_chk:
                for info in zf_chk.infolist():
                    norm_fn = info.filename.replace("\\", "/")
                    if norm_fn.startswith("/") or ".." in [p for p in norm_fn.split("/") if p]:
                        raise RuntimeError(f"检测到非法压缩包路径 (Zip-Slip): {info.filename}")
            stage_extract = os.path.join(os.path.dirname(os.path.abspath(template_dir)), f".staging-tpl-{int(time.time())}")
            os.makedirs(stage_extract, exist_ok=True)
            _emit("extracting", f"正在解压 macOS Claude.app v{ver}...", 85, ver)
            r_un = platform_util.run_quiet(["ditto", "-xk", zip_path, stage_extract], timeout=60)
            if r_un.returncode != 0:
                raise RuntimeError(f"ditto 解压失败: {r_un.stderr}")
            app_bundle = os.path.join(stage_extract, "Claude.app")
            if not os.path.isdir(app_bundle):
                raise RuntimeError("解压结果中未找到 Claude.app")
            sig_ok, sig_info = signature_verifier(app_bundle)
            if not sig_ok:
                raise RuntimeError(f"macOS codesign 官方签名校验失败: {sig_info}")
            fname = os.path.basename(urllib.parse.urlsplit(dl_url).path)
        else:
            _emit("manifest", f"出口通过 ({exit_ip})，正在拉取官方 RELEASES 清单...", 10)
            rel_bytes, _, _ = _http_get_via_local_proxy(local_port, base_url.rstrip("/") + "/RELEASES", timeout=30.0, ssl_context=ssl_context)
            rel = parse_releases_text(rel_bytes.decode("utf-8-sig", errors="replace"))
            ver, fname, total_est = rel["version"], rel["filename"], rel["size"]
            nupkg_path = os.path.join(work_tmp.name, fname)
            _emit("downloading", f"正在经独立代理 ({exit_ip}) 下载官方 v{ver} ({total_est / 1048576:.1f} MB)...", 15, ver)

            def _dl_prog(got: int, total: int):
                denom = total or total_est or 1
                _emit("downloading", f"正在下载官方 v{ver}: {got / 1048576:.1f} / {denom / 1048576:.1f} MB", min(80, 15 + int((got / denom) * 65)), ver)

            _, got_sha1, got_size = _http_get_via_local_proxy(
                local_port, base_url.rstrip("/") + "/" + fname, timeout=180.0, ssl_context=ssl_context,
                stream_to_path=nupkg_path, hash_alg="sha1", progress_cb=_dl_prog,
            )
            _emit("verifying", "正在校验安装包 SHA-1 哈希...", 83, ver)
            if got_sha1 != rel["sha1"]:
                raise RuntimeError(f"SHA-1 校验失败 (实测={got_sha1[:10]}, 期望={rel['sha1'][:10]})")

            _emit("extracting", f"SHA-1 通过，正在绿色解压 v{ver}...", 88, ver)
            stage_extract = os.path.join(os.path.dirname(os.path.abspath(template_dir)), f".staging-tpl-{int(time.time())}-{uuid.uuid4().hex[:6]}")
            core_exe = _safe_extract_nupkg(nupkg_path, stage_extract)
            _emit("verifying", "正在校验 Anthropic 官方数字签名...", 93, ver)
            sig_ok, sig_info = signature_verifier(core_exe)
            if not sig_ok:
                raise RuntimeError(f"官方数字签名校验失败 ({sig_info})")

        meta = {
            "version": ver,
            "sha1": got_sha1,
            "size": got_size,
            "filename": fname,
            "downloaded_via_exit_ip": exit_ip,
            "installed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "signature": sig_info,
        }
        with open(os.path.join(stage_extract, META_FILE), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)

        archived_prev = ""
        if os.path.exists(template_dir):
            stamp = time.strftime("%Y%m%d-%H%M%S")
            archived_prev = os.path.join(os.path.dirname(os.path.abspath(template_dir)), f"template-archive-{stamp}-{uuid.uuid4().hex[:6]}")
            shutil.move(template_dir, archived_prev)
        try:
            shutil.move(stage_extract, template_dir)
        except Exception:
            if archived_prev and os.path.exists(archived_prev) and not os.path.exists(template_dir):
                try:
                    shutil.move(archived_prev, template_dir)
                except OSError:
                    pass
            raise

        _emit("done", f"官方桌面端模板 v{ver} 已就绪", 100, ver, ok=True)
        return {"ok": True, "version": ver, "template_dir": template_dir, "exit_ip": exit_ip, "archived_previous": archived_prev}
    except Exception as exc:
        if stage_extract and os.path.isdir(stage_extract):
            shutil.rmtree(stage_extract, ignore_errors=True)
        msg = str(exc)
        if str(mode or "").strip().lower() == "external" and "downloads.claude.ai" in msg:
            msg += "（提示：若外部代理启用了阻断 downloads.claude.ai 的防更新规则，请改用内置独立代理或临时放行该域名后重试）"
        _emit("error", msg, 100, ok=False)
        raise RuntimeError(msg) from exc
    finally:
        _stop_ephemeral_download_proxy(mh, br, th)
        try:
            work_tmp.cleanup()
        except OSError:
            pass
        platform_util.release_os_mutex(mtx_handle)


def check_latest_template_version(
    *,
    mode: str,
    upstream_raw: str = "",
    external_port: int = 0,
    template_dir: str = TEMPLATE_DIR,
    base_url: str = WIN_DESKTOP_BASE_URL,
    probe_urls: tuple[str, str] = slot_guard.DEFAULT_PROBES,
    ssl_context: ssl.SSLContext | None = None,
    allow_loopback_targets: bool = False,
    allow_non_public: bool = False,
) -> dict:
    work_tmp = tempfile.TemporaryDirectory(prefix="sbclaude-chk-", ignore_cleanup_errors=True)
    mh = br = th = None
    try:
        local_port, mh, br, th = _start_ephemeral_download_proxy(mode, upstream_raw, external_port, work_tmp.name, allow_loopback_targets)
        probe = slot_guard.probe_exit_ip_via_local_port(local_port, probe_urls=probe_urls, timeout=12.0, ssl_context=ssl_context, allow_non_public=allow_non_public)
        if not probe.get("ok"):
            raise RuntimeError(f"出口校验失败: {probe.get('error')}")
        if platform_util.IS_MACOS and base_url == WIN_DESKTOP_BASE_URL:
            raw, _, _ = _http_get_via_local_proxy(local_port, MAC_DESKTOP_RELEASES_JSON, timeout=25.0, ssl_context=ssl_context)
            latest_ver = str(json.loads(raw.decode("utf-8", errors="replace")).get("currentRelease") or "")
        else:
            raw, _, _ = _http_get_via_local_proxy(local_port, base_url.rstrip("/") + "/RELEASES", timeout=25.0, ssl_context=ssl_context)
            latest_ver = parse_releases_text(raw.decode("utf-8-sig", errors="replace"))["version"]
        cur = get_template_info(template_dir)
        return {
            "ok": True,
            "current_version": cur.get("version") or "",
            "latest_version": latest_ver,
            "update_available": (not cur["ready"]) or (cur.get("version") != latest_ver),
            "exit_ip": probe["ip"],
        }
    finally:
        _stop_ephemeral_download_proxy(mh, br, th)
        try:
            work_tmp.cleanup()
        except OSError:
            pass


def download_official_cli_template(
    *,
    mode: str,
    upstream_raw: str = "",
    external_port: int = 0,
    cli_dir: str = CLI_TEMPLATE_DIR,
    install_ps1_url: str = OFFICIAL_CLI_INSTALL_PS1,
    bucket_url_override: str = "",
    probe_urls: tuple[str, str] = slot_guard.DEFAULT_PROBES,
    ssl_context: ssl.SSLContext | None = None,
    signature_verifier=verify_code_signature,
    progress_cb=None,
    allow_loopback_targets: bool = False,
    allow_non_public: bool = False,
) -> dict:
    def _emit(stage: str, message: str, percent: int = 0, version: str = "", ok: bool | None = None):
        if progress_cb:
            try:
                progress_cb({"stage": stage, "message": message, "percent": max(0, min(100, int(percent))), "version": version, "ok": ok})
            except Exception:
                pass

    mtx_ok, mtx_handle, mtx_msg = platform_util.acquire_os_mutex(cli_dir)
    if not mtx_ok:
        raise RuntimeError(mtx_msg)

    work_tmp = tempfile.TemporaryDirectory(prefix="sbclaude-cli-", ignore_cleanup_errors=True)
    mh = br = th = None
    try:
        _emit("proxy", "正在启动临时独立代理并校验出口...", 3)
        local_port, mh, br, th = _start_ephemeral_download_proxy(mode, upstream_raw, external_port, work_tmp.name, allow_loopback_targets)
        probe = slot_guard.probe_exit_ip_via_local_port(local_port, probe_urls=probe_urls, timeout=14.0, ssl_context=ssl_context, allow_non_public=allow_non_public)
        if not probe.get("ok"):
            raise RuntimeError(f"下载前出口校验未通过：{probe.get('error')}")
        exit_ip = probe["ip"]

        if bucket_url_override:
            bucket = bucket_url_override.rstrip("/")
        else:
            _emit("manifest", f"出口通过 ({exit_ip})，正在解析官方 Claude Code 分发源...", 8)
            ps1_bytes, _, _ = _http_get_via_local_proxy(local_port, install_ps1_url, timeout=25.0, ssl_context=ssl_context)
            bucket = parse_cli_bucket_from_install_ps1(ps1_bytes.decode("utf-8-sig", errors="replace"))

        _emit("manifest", "正在获取最新 Claude Code 版本号与 SHA-256 清单...", 14)
        ver_bytes, _, _ = _http_get_via_local_proxy(local_port, f"{bucket}/latest", timeout=25.0, ssl_context=ssl_context)
        ver = ver_bytes.decode("utf-8", errors="replace").strip()
        if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$", ver):
            raise RuntimeError(f"异常版本号: {ver[:40]}")

        man_bytes, _, _ = _http_get_via_local_proxy(local_port, f"{bucket}/{ver}/manifest.json", timeout=25.0, ssl_context=ssl_context)
        manifest = json.loads(man_bytes.decode("utf-8", errors="replace"))
        if platform_util.IS_WINDOWS:
            plat_key, remote_bin, local_bin = "win32-x64", "claude.exe", "claude-cli-core.exe"
        elif platform_util.IS_MACOS:
            plat_key = "darwin-arm64" if platform_util.IS_ARM64 else "darwin-x64"
            remote_bin, local_bin = "claude", "claude-cli-core"
        else:
            plat_key, remote_bin, local_bin = "linux-x64", "claude", "claude-cli-core"

        pinfo = ((manifest.get("platforms") or {}).get(plat_key)) or {}
        expect_sha256 = str(pinfo.get("checksum") or "").strip().upper()
        if not re.match(r"^[A-F0-9]{64}$", expect_sha256):
            raise RuntimeError(f"manifest.json 缺少有效的 {plat_key} SHA-256 校验值")
        est_size = int(pinfo.get("size") or 0)

        stage_dir = os.path.join(os.path.dirname(os.path.abspath(cli_dir)), f".staging-cli-{int(time.time())}")
        os.makedirs(stage_dir, exist_ok=True)
        stage_exe = os.path.join(stage_dir, local_bin)
        _emit("downloading", f"正在下载 Claude Code CLI v{ver} ({plat_key})...", 18, ver)

        def _dl_prog(got: int, total: int):
            denom = total or est_size or 1
            _emit("downloading", f"正在下载 CLI v{ver}: {got / 1048576:.1f} / {denom / 1048576:.1f} MB", min(84, 18 + int((got / denom) * 65)), ver)

        _, got_sha256, got_size = _http_get_via_local_proxy(
            local_port, f"{bucket}/{ver}/{plat_key}/{remote_bin}", timeout=180.0, ssl_context=ssl_context,
            stream_to_path=stage_exe, hash_alg="sha256", progress_cb=_dl_prog,
        )
        if not platform_util.IS_WINDOWS:
            os.chmod(stage_exe, 0o755)

        _emit("verifying", "正在校验 SHA-256 哈希...", 87, ver)
        if got_sha256 != expect_sha256:
            raise RuntimeError(f"CLI SHA-256 校验失败 (got={got_sha256[:12]}, expect={expect_sha256[:12]})")

        _emit("verifying", "正在校验 Anthropic 官方签名...", 93, ver)
        sig_ok, sig_info = signature_verifier(stage_exe)
        if not sig_ok:
            raise RuntimeError(f"CLI 官方数字签名校验失败 ({sig_info})")

        meta = {
            "version": ver,
            "platform": plat_key,
            "sha256": got_sha256,
            "size": got_size,
            "downloaded_via_exit_ip": exit_ip,
            "installed_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "signature": sig_info,
        }
        with open(os.path.join(stage_dir, CLI_META_FILE), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)

        archived_prev = ""
        if os.path.exists(cli_dir):
            stamp = time.strftime("%Y%m%d-%H%M%S")
            archived_prev = os.path.join(os.path.dirname(os.path.abspath(cli_dir)), f"cli-template-archive-{stamp}-{uuid.uuid4().hex[:6]}")
            shutil.move(cli_dir, archived_prev)
        try:
            shutil.move(stage_dir, cli_dir)
        except Exception:
            if archived_prev and os.path.exists(archived_prev) and not os.path.exists(cli_dir):
                try:
                    shutil.move(archived_prev, cli_dir)
                except OSError:
                    pass
            raise

        _emit("done", f"官方 Claude Code CLI v{ver} 已就绪", 100, ver, ok=True)
        return {"ok": True, "version": ver, "cli_dir": cli_dir, "exit_ip": exit_ip, "archived_previous": archived_prev}
    except Exception as exc:
        if "stage_dir" in locals() and stage_dir and os.path.isdir(stage_dir):
            shutil.rmtree(stage_dir, ignore_errors=True)
        _emit("error", str(exc), 100, ok=False)
        raise
    finally:
        _stop_ephemeral_download_proxy(mh, br, th)
        try:
            work_tmp.cleanup()
        except OSError:
            pass
        platform_util.release_os_mutex(mtx_handle)
