"""Cross-platform 11-item automatic deep leak audit & live TCP/UDP capture for SBClaude."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import env_cleaner
import platform_util
import slot_browser_fp
import slot_guard
import slot_mihomo
import slot_watchdog
from slot_proxy import SlotProxyServer

DEFAULT_ANTHROPIC_ENDPOINTS = (
    "https://api.anthropic.com/v1/messages",
    "https://platform.claude.com/",
)
CLAUDE_PURITY_ENDPOINTS = (
    "https://claude.ai/",
    "https://api.anthropic.com/v1/messages",
    "https://platform.claude.com/",
)


def classify_tcp_connection(
    remote_addr: str,
    remote_port: int,
    state: str,
    allowed_port: int,
    *,
    local_addr: str = "",
    local_port: int = 0,
    extra_loopback_ports: tuple[int, ...] = (),
) -> tuple[bool, str]:
    st = str(state or "").strip().lower()
    raddr = str(remote_addr or "").strip()
    rport = int(remote_port or 0)
    laddr = str(local_addr or "").strip()
    lport = int(local_port or 0)
    if st in ("bound", "listen") and rport == 0 and raddr in ("0.0.0.0", "::", "127.0.0.1", "::1", ""):
        return True, "本地监听/未建外连"
    if st in ("timewait", "time_wait", "closewait", "close_wait", "closed") and raddr in ("127.0.0.1", "::1"):
        return True, "回环历史连接收尾"
    if raddr == "127.0.0.1" and rport == int(allowed_port):
        return True, f"专属端口 127.0.0.1:{allowed_port}"
    if raddr == "127.0.0.1" and extra_loopback_ports:
        if rport in extra_loopback_ports or (laddr == "127.0.0.1" and lport in extra_loopback_ports):
            cdp_p = rport if rport in extra_loopback_ports else lport
            return True, f"回环 CDP 守护 127.0.0.1:{cdp_p}"
    return False, f"高危: 异常连接 {raddr}:{rport} ({state})"


def query_slot_live_connections(slot_id: str, allowed_port: int, slots_dir: str = config.SLOTS_DIR) -> dict:
    sid = config.validate_slot_id(slot_id)
    rt = slot_watchdog.is_slot_running(sid, slots_dir)
    app_pids = rt.get("app_pids", [])
    cli_pids = rt.get("cli_pids", [])
    browser_pids = rt.get("browser_pids", [])
    pid_names = rt.get("pid_names", {}) or {}
    all_pids = sorted(set(app_pids + cli_pids + browser_pids))
    pid_role = {p: "Desktop" for p in app_pids}
    for p in cli_pids:
        pid_role[p] = "CLI"
    for p in browser_pids:
        pid_role[p] = "Browser"

    def _proc_label(p: int, role: str) -> str:
        nm = str(pid_names.get(p) or "").strip()
        return f"{role} ({nm})" if nm else role

    if not all_pids:
        return {
            "ok": True,
            "running": False,
            "app_count": 0,
            "cli_count": 0,
            "browser_count": 0,
            "total_procs": 0,
            "established_safe": 0,
            "safe_count": 0,
            "unsafe_count": 0,
            "udp_count": 0,
            "connections": [],
        }

    cdp_port = slot_browser_fp.read_active_browser_cdp_port(sid, slots_dir) if browser_pids else 0
    browser_extra_ports = (cdp_port,) if cdp_port > 0 else ()

    conns: list[dict] = []
    established_safe = unsafe_count = udp_count = 0

    if platform_util.IS_WINDOWS:
        pid_csv = ",".join(str(p) for p in all_pids)
        ps = (
            f"$pids = @({pid_csv}); "
            "$tcps = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess }); "
            "foreach ($c in $tcps) { Write-Output ('TCP|' + $c.OwningProcess + '|' + $c.LocalAddress + ':' + $c.LocalPort + '|' + $c.RemoteAddress + '|' + $c.RemotePort + '|' + $c.State) }; "
            "$udps = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $pids -contains $_.OwningProcess }); "
            "foreach ($u in $udps) { Write-Output ('UDP|' + $u.OwningProcess + '|' + $u.LocalAddress + ':' + $u.LocalPort) }"
        )
        res = platform_util.run_quiet(["powershell.exe", "-NoProfile", "-Command", ps], timeout=8)
        for ln in res.stdout.splitlines():
            if ln.startswith("TCP|"):
                parts = ln.split("|")
                if len(parts) < 6:
                    continue
                pid, local_ep, raddr, rport, state = int(parts[1]), parts[2], parts[3], (int(parts[4]) if parts[4].isdigit() else 0), parts[5]
                role = pid_role.get(pid, "Slot")
                if state.lower() in ("bound", "listen") and rport == 0 and raddr in ("0.0.0.0", "::", "127.0.0.1", "::1", ""):
                    continue
                lh, lp_s = local_ep.rsplit(":", 1) if ":" in local_ep else (local_ep, "0")
                lp = int(lp_s) if lp_s.isdigit() else 0
                extra_ports = browser_extra_ports if role == "Browser" else ()
                safe, label = classify_tcp_connection(raddr, rport, state, allowed_port, local_addr=lh, local_port=lp, extra_loopback_ports=extra_ports)
                if safe:
                    established_safe += 1
                else:
                    unsafe_count += 1
                conns.append({"pid": pid, "role": role, "process": _proc_label(pid, role), "proto": "TCP", "local": local_ep, "remote": f"{raddr}:{rport}", "state": state, "safe": safe, "label": label})
            elif ln.startswith("UDP|"):
                parts = ln.split("|")
                if len(parts) < 3:
                    continue
                pid = int(parts[1])
                role = pid_role.get(pid, "Slot")
                ep = parts[2].strip()
                # Chromium / Electron passively opens local-only loopback / mDNS (:5353) listeners; flag all external & CLI UDP
                if role in ("Browser", "Desktop") and (ep.endswith(":5353") or ep.startswith(("127.0.0.1:", "[::1]:", "::1:"))):
                    continue
                udp_count += 1
                unsafe_count += 1
                conns.append({"pid": pid, "role": role, "process": _proc_label(pid, role), "proto": "UDP", "local": ep, "remote": "*:*", "state": "UDP", "safe": False, "label": "高危: 检测到 UDP 端点!"})
    else:
        pid_csv = ",".join(str(p) for p in all_pids)
        res = platform_util.run_quiet(["lsof", "-nP", "-a", "-p", pid_csv, "-i"], timeout=6)
        for ln in res.stdout.splitlines()[1:]:
            parts = ln.split()
            if len(parts) < 9 or not parts[1].isdigit():
                continue
            pid = int(parts[1])
            role = pid_role.get(pid, "Slot")
            proto = parts[7].upper()
            name = parts[8]
            if proto == "UDP":
                if role in ("Browser", "Desktop") and "->" not in name and (name.endswith(":5353") or name.startswith(("127.0.0.1:", "[::1]:"))):
                    continue
                udp_count += 1
                unsafe_count += 1
                conns.append({"pid": pid, "role": role, "process": _proc_label(pid, role), "proto": "UDP", "local": name, "remote": "*:*", "state": "UDP", "safe": False, "label": "高危: 检测到 UDP 端点!"})
            elif "->" in name:
                loc, rem = name.split("->", 1)
                lh, lp_s = loc.rsplit(":", 1) if ":" in loc else (loc, "0")
                lp = int(lp_s) if lp_s.isdigit() else 0
                rh, rp_s = rem.rsplit(":", 1) if ":" in rem else (rem, "0")
                rp = int(rp_s) if rp_s.isdigit() else 0
                lh = lh.strip("[]")
                rh = rh.strip("[]")
                st_tok = parts[9].strip("()") if len(parts) >= 10 else "ESTABLISHED"
                extra_ports = browser_extra_ports if role == "Browser" else ()
                safe, label = classify_tcp_connection(rh, rp, st_tok, allowed_port, local_addr=lh, local_port=lp, extra_loopback_ports=extra_ports)
                if safe:
                    established_safe += 1
                else:
                    unsafe_count += 1
                conns.append({"pid": pid, "role": role, "process": _proc_label(pid, role), "proto": "TCP", "local": loc, "remote": rem, "state": st_tok, "safe": safe, "label": label})

    conns.sort(key=lambda x: (x["safe"], x["role"], x["remote"]))
    return {
        "ok": unsafe_count == 0,
        "running": True,
        "app_count": len(app_pids),
        "cli_count": len(cli_pids),
        "browser_count": len(browser_pids),
        "total_procs": len(all_pids),
        "established_safe": established_safe,
        "safe_count": established_safe,
        "unsafe_count": unsafe_count,
        "udp_count": udp_count,
        "connections": conns[:80],
    }


def probe_anthropic_endpoints_via_local_port(
    local_port: int,
    *,
    endpoints: tuple[str, ...] = DEFAULT_ANTHROPIC_ENDPOINTS,
    timeout: float = 10.0,
    ssl_context: ssl.SSLContext | None = None,
) -> tuple[bool, str]:
    parts: list[str] = []
    all_clean = True
    for url in endpoints:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        rel = parsed.path or "/"
        conn: http.client.HTTPConnection | None = None
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection("127.0.0.1", int(local_port), timeout=timeout, context=ssl_context or ssl.create_default_context())
                conn.set_tunnel(host, port)
                req_target = rel
            else:
                conn = http.client.HTTPConnection("127.0.0.1", int(local_port), timeout=timeout)
                req_target = url
            conn.request("GET", req_target, headers={"Host": host if port in (80, 443) else f"{host}:{port}", "User-Agent": "claude-cli/2.1.0 (external, cli)", "Connection": "close"})
            resp = conn.getresponse()
            code = resp.status
            body = resp.read(512).decode("utf-8", errors="ignore")
            cf_hdr = (resp.getheader("cf-mitigated") or "").lower()
            cf_hit = ("just a moment" in body.lower()) or ("cf-mitigated" in body.lower()) or ("challenge" in cf_hdr)
            if cf_hit or (code == 403 and "cloudflare" in body.lower()):
                all_clean = False
            parts.append(f"{host}->HTTP {code}{' (CF拦截!)' if cf_hit else ''}")
        except Exception as exc:
            all_clean = False
            parts.append(f"{host}->ERR({exc})")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return all_clean, " | ".join(parts)


def run_slot_purity_check(
    slot: dict,
    *,
    slots_dir: str = config.SLOTS_DIR,
    store: config.SlotStore | None = None,
    geo_url_override: str | None = None,
    endpoints: tuple[str, ...] = CLAUDE_PURITY_ENDPOINTS,
    probe_urls: tuple[str, str] = slot_guard.DEFAULT_PROBES,
    ssl_context: ssl.SSLContext | None = None,
    allow_non_public: bool = False,
) -> dict:
    """Pre-registration IP purity & Anthropic Cloudflare reachability check strictly via 127.0.0.1:<slot_port>."""
    sid = slot["id"]
    port = int(slot["local_port"])
    paths = config.slot_paths(sid, slots_dir)
    mode = str(slot.get("mode") or "mihomo").lower()

    temp_mihomo = temp_proxy = temp_thread = None
    if not slot_guard.is_local_port_open(port, timeout=0.4) and store is not None:
        if mode == "mihomo":
            temp_mihomo = slot_mihomo.ManagedMihomoProcess(port, store.decrypt_upstream(slot), paths["mihomo_dir"])
            temp_mihomo.start(wait_timeout=8.0)
        elif mode == "bridge":
            temp_proxy = SlotProxyServer(port, store.decrypt_upstream(slot))
            temp_thread = threading.Thread(target=temp_proxy.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
            temp_thread.start()

    try:
        if not slot_guard.is_local_port_open(port, timeout=0.6):
            raise RuntimeError(f"专属端口 127.0.0.1:{port} 未监听，无法执行出口纯净度体检")

        pr = slot_guard.probe_exit_ip_via_local_port(
            port,
            probe_urls=probe_urls,
            timeout=10.0,
            ssl_context=ssl_context,
            allow_non_public=allow_non_public,
        )
        ip_match = bool(pr.get("ok")) and pr.get("ip") == slot["expected_exit_ip"]
        measured_ip = str(pr.get("ip") or slot["expected_exit_ip"])
        geo = slot_guard.fetch_exit_ip_geo(
            port,
            measured_ip,
            geo_url_override=geo_url_override,
            force_refresh=True,
            timeout=8.0,
        )
        anth_ok, anth_detail = probe_anthropic_endpoints_via_local_port(
            port,
            endpoints=endpoints,
            timeout=10.0,
            ssl_context=ssl_context,
        )

        warnings: list[str] = []
        if not ip_match:
            warnings.append(f"出口不匹配或探测异常（实测={pr.get('ip') or pr.get('error')}，绑定={slot['expected_exit_ip']}）")
        geo_unknown = (not geo.get("ok")) and (not geo.get("blocked"))
        if geo_unknown:
            warnings.append(f"归属地与纯净度上游查询失败（{geo.get('error') or '限流/超时'}），无法确认是否为纯净住宅 IP")
        for r in geo.get("purity_reasons") or []:
            warnings.append(r)
        if not anth_ok:
            warnings.append(f"Anthropic/Claude 端点疑似 Cloudflare 拦截或超时：{anth_detail}")

        if geo.get("blocked") or not ip_match:
            grade, grade_label = "risk", "高危不建议注册"
        elif geo_unknown or geo.get("purity") in ("warn", "unknown") or not anth_ok:
            grade, grade_label = "warn", "存在风控预警或待复核（建议谨慎或重试/换纯净住宅 IP）"
        else:
            grade, grade_label = "clean", "住宅纯净 · 可安全注册/使用"

        slot_guard.append_slot_log(
            sid,
            f"[PurityCheck] {grade_label} | IP={measured_ip} | ISP={geo.get('isp', '')} | hosting={geo.get('hosting')} proxy={geo.get('proxy')} | {anth_detail}",
            "OK" if grade == "clean" else ("WARN" if grade == "warn" else "ERROR"),
            slots_dir,
        )
        return {
            "ok": True,
            "slot_id": sid,
            "ready": grade == "clean",
            "grade": grade,
            "grade_label": grade_label,
            "ip_match": ip_match,
            "measured_ip": measured_ip,
            "ms": pr.get("ms", 0),
            "geo": geo,
            "anthropic_ok": anth_ok,
            "anthropic_detail": anth_detail,
            "warnings": warnings,
            "checked_at": time.strftime("%H:%M:%S"),
        }
    finally:
        if temp_proxy is not None:
            temp_proxy.shutdown_and_sever()
        if temp_thread is not None:
            temp_thread.join(timeout=2.0)
        if temp_mihomo is not None:
            temp_mihomo.stop()


def _run_proxy_probe_worker(out_file: str = "") -> int:
    """Headless worker used by Audit #9 in both Lite Python mode and Frozen PyInstaller Desktop App mode."""
    proxy_str = str(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or "").strip()
    result: dict = {"ok": False, "ip": "", "error": ""}
    try:
        u = urllib.parse.urlsplit(proxy_str)
        if not u.hostname or not u.port:
            raise ValueError(f"HTTPS_PROXY 无效: {proxy_str}")
        c = http.client.HTTPSConnection(u.hostname, int(u.port), timeout=10, context=ssl.create_default_context())
        try:
            c.set_tunnel("api.ipify.org", 443)
            c.request("GET", "/?format=json", headers={"Host": "api.ipify.org", "Connection": "close"})
            body = c.getresponse().read(1024).decode("utf-8", errors="replace").strip()
            result = {"ok": True, "ip": str(json.loads(body).get("ip") or "").strip(), "error": ""}
        finally:
            c.close()
    except Exception as exc:
        result = {"ok": False, "ip": "", "error": str(exc)}
    payload = json.dumps(result, ensure_ascii=False)
    if out_file:
        with open(out_file, "w", encoding="utf-8") as f:
            f.write(payload)
    elif sys.stdout is not None:
        sys.stdout.write(payload + "\n")
        sys.stdout.flush()
    return 0 if result["ok"] else 1


def audit_subprocess_proxy_inheritance(slot: dict, slots_dir: str = config.SLOTS_DIR) -> tuple[bool, str]:
    env = slot_watchdog.build_slot_process_env(slot, slots_dir=slots_dir)
    port = int(slot["local_port"])
    expect = slot["expected_exit_ip"]
    paths = config.slot_paths(slot["id"], slots_dir)
    os.makedirs(paths["temp_dir"], exist_ok=True)
    probe_out = os.path.join(paths["temp_dir"], f"proxy-probe-{os.getpid()}-{int(time.time() * 1000)}.json")
    try:
        if config.IS_FROZEN:
            cmd = [sys.executable, "--internal-slot_audit", "--probe-env-proxy", "--out-file", probe_out]
        else:
            cmd = [sys.executable, "-B", os.path.abspath(__file__), "--probe-env-proxy", "--out-file", probe_out]
        res = platform_util.run_quiet(cmd, env=env, timeout=14)
        got_ip = ""
        err_msg = ""
        if os.path.isfile(probe_out):
            try:
                with open(probe_out, "r", encoding="utf-8") as f:
                    pdata = json.load(f)
                got_ip = str(pdata.get("ip") or "").strip()
                err_msg = str(pdata.get("error") or "")
            finally:
                try:
                    os.remove(probe_out)
                except OSError:
                    pass
        if res.returncode != 0 or not got_ip:
            return False, f"子进程代理继承探测失败: {(err_msg or res.stderr or res.stdout).strip()[:120]}"
        py_ok = got_ip == expect
        # Also test native OS curl inheriting HTTPS_PROXY implicitly (no -x flag) if curl exists
        import shutil
        curl_exe = shutil.which("curl.exe" if platform_util.IS_WINDOWS else "curl")
        curl_note = "curl=跳过"
        curl_ok = True
        if curl_exe:
            cr = platform_util.run_quiet([curl_exe, "-fsS", "--max-time", "10", "https://api.ipify.org/"], env=env, timeout=12)
            curl_ip = cr.stdout.strip()
            curl_ok = (cr.returncode == 0) and (curl_ip == expect)
            curl_note = f"原生curl隐式继承出口={curl_ip or 'ERR'}"
        return (py_ok and curl_ok), f"子进程={got_ip} | {curl_note} (期望={expect}, 端口=:{port})"
    except Exception as exc:
        return False, f"子进程代理继承异常: {exc}"
    finally:
        if os.path.isfile(probe_out):
            try:
                os.remove(probe_out)
            except OSError:
                pass


def run_deep_audit(slot: dict, all_slots: list[dict], *, slots_dir: str = config.SLOTS_DIR, store: config.SlotStore | None = None) -> dict:
    sid = slot["id"]
    port = int(slot["local_port"])
    paths = config.slot_paths(sid, slots_dir)
    mode = str(slot.get("mode") or "mihomo").lower()

    temp_mihomo = temp_proxy = temp_thread = None
    if not slot_guard.is_local_port_open(port, timeout=0.4) and store is not None:
        if mode == "mihomo":
            temp_mihomo = slot_mihomo.ManagedMihomoProcess(port, store.decrypt_upstream(slot), paths["mihomo_dir"])
            temp_mihomo.start(wait_timeout=8.0)
        elif mode == "bridge":
            temp_proxy = SlotProxyServer(port, store.decrypt_upstream(slot))
            temp_thread = threading.Thread(target=temp_proxy.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
            temp_thread.start()

    try:
        def _a1():
            r = env_cleaner.scan_legacy_residue(check_system=True)
            return r["ok"], r["summary"]

        def _a2():
            disable_cowork = slot_guard.is_disable_cowork_enabled()
            cc_ok = (
                os.path.isfile(os.path.join(paths["user_data_dir"], "claude-code"))
                and os.path.isfile(os.path.join(paths["user_data_dir"], "claude-code-fixed"))
            )
            cw_ok = (not disable_cowork) or all(
                os.path.isfile(os.path.join(paths["user_data_dir"], name))
                for name in ("claude-code-vm", "vm_bundles", "ssh-cli-cache")
            )
            dcfg_res = slot_guard.heal_slot_desktop_config(slot, slots_dir=slots_dir, disable_cowork=disable_cowork)
            cfg_healed = dcfg_res.get("healed") or []
            ext_mcp_warns = dcfg_res.get("external_mcp_warnings") or []
            ok = cc_ok and cw_ok
            parts = [
                "内置 claude-code 已锁死（请用槽位受保护 CLI 终端）" if cc_ok else "缺少 claude-code 只读占位",
                ("Cowork/VM 已禁用占位" if cw_ok else "Cowork/VM 占位缺失") if disable_cowork else "Cowork 处于手动启用态",
                f"MCP/配置自愈={len(cfg_healed)}",
            ]
            if ext_mcp_warns:
                parts.append(f"外部MCP提醒({len(ext_mcp_warns)}项无独立防火墙锁)")
            return ok, " | ".join(parts)

        def _a3():
            _, healed = slot_guard.heal_slot_settings_env(slot, slots_dir=slots_dir)
            with open(paths["settings_path"], "r", encoding="utf-8") as f:
                cfg = json.load(f)
            deny_ok = all(r in set((cfg.get("permissions") or {}).get("deny") or []) for r in slot_guard.required_permissions_deny())
            env_map = cfg.get("env") or {}
            env_ok = env_map.get("DISABLE_TELEMETRY") == "1" and env_map.get("HTTP_PROXY") == f"http://127.0.0.1:{port}"
            cli_note, cli_ok = "CLI 模板未安装(仅桌面模式)", True
            if os.path.isfile(paths["cli_exe_path"]):
                r = platform_util.run_quiet([paths["cli_exe_path"], "auth", "status"], env=slot_watchdog.build_slot_process_env(slot, slots_dir=slots_dir), timeout=15)
                data = json.loads(r.stdout.strip()) if r.stdout.strip().startswith("{") else {}
                ana_off = data.get("analyticsDisabled") is True
                dir_ok = os.path.normcase(str(data.get("configDirectory") or "")) == os.path.normcase(paths["profile_dir"])
                cli_ok = ana_off and dir_ok
                cli_note = f"CLI analyticsDisabled={data.get('analyticsDisabled')} | configDir匹配={dir_ok}"
            return (env_ok and deny_ok and cli_ok), f"env={env_ok} | deny红线={deny_ok} (自愈{len(healed)}) | {cli_note}"

        def _a4():
            exists = os.path.isfile(config.BLOCKER_SCRIPT)
            return exists, f"脏浏览器拦截脚本就绪 ({os.path.basename(config.BLOCKER_SCRIPT)})" if exists else "拦截脚本缺失"

        def _a5():
            if platform_util.IS_MACOS:
                cur_mac = (slot_watchdog.read_claude_uri_binding() or "").strip()
                cur_ml = cur_mac.lower()
                if cur_mac and ("anthropic" in cur_ml or "claudefordesktop" in cur_ml):
                    return False, f"高危: macOS claude:// 当前指向未受保护的官方客户端 ({cur_mac})，请在网络防御中绑定 SBClaude 智能路由"
                if "sbclaude" in cur_ml:
                    return True, f"macOS claude:// 已绑定 SBClaude 智能路由 ({cur_mac})"
                return True, f"macOS claude:// 路由: {cur_mac or '未指定默认应用(建议绑定 SBClaude.app 或使用保护台剪贴板定向投递)'}"
            if not platform_util.IS_WINDOWS:
                return True, "当前系统由沙盒隔离管理 claude:// 回调"
            cur = slot_watchdog.read_claude_uri_reg() or ""
            cur_l = cur.lower()
            is_sb = any(tok in cur_l for tok in ("sbclaude", "launch-desktop-silent.vbs", "--internal-slot_watchdog"))
            if cur and ("cg-claude-" in cur_l) and not is_sb:
                return False, f"警告: claude:// 被槽位裸程序抢占 ({cur[:96]})，绕过了防串号智能路由，请点击「绑定安全协议入口」"
            if cur and ("claude.exe" in cur_l) and not is_sb:
                return False, f"高危: claude:// 指向未受保护的官方客户端 ({cur[:96]})，请点击「绑定安全协议入口」"
            return True, f"当前 claude:// 路由: {cur or '未绑定(建议在环境工具中绑定安全入口)'}"

        def _a6():
            os_tz = platform_util.get_os_timezone_and_region()
            geo = slot_guard.fetch_exit_ip_geo(port, slot["expected_exit_ip"]) if slot_guard.is_local_port_open(port, timeout=0.4) else slot_guard.get_cached_geo(slot["expected_exit_ip"])
            cmp_res = platform_util.compare_os_tz_with_exit_geo(os_tz, geo)
            return cmp_res["ok"], f"{cmp_res['detail']}{(' | 建议: ' + cmp_res['fix_hint']) if cmp_res.get('fix_hint') else ''}"

        def _a7():
            if not slot_guard.is_local_port_open(port, timeout=0.6):
                return False, f"专属端口 127.0.0.1:{port} 未监听"
            pr = slot_guard.probe_exit_ip_via_local_port(port, timeout=10.0)
            ok = bool(pr.get("ok")) and pr.get("ip") == slot["expected_exit_ip"]
            cnt = slot_guard.record_exit_history(sid, pr["ip"], slots_dir) if (ok and pr.get("ip")) else slot_guard.get_exit_history_48h_count(sid, slots_dir)
            return ok, f"双栈实测={pr.get('ip')} | 绑定={slot['expected_exit_ip']} | 48h唯一IP={cnt} | {pr.get('ms', 0)}ms"

        def _a8():
            if not slot_guard.is_local_port_open(port, timeout=0.6):
                return False, f"专属端口 127.0.0.1:{port} 未监听"
            return probe_anthropic_endpoints_via_local_port(port, timeout=10.0)

        def _a9():
            if not slot_guard.is_local_port_open(port, timeout=0.6):
                return False, f"专属端口 127.0.0.1:{port} 未监听"
            return audit_subprocess_proxy_inheritance(slot, slots_dir=slots_dir)

        def _a10():
            import shutil as _sh
            bad_git: list[str] = []
            git_note = "未安装(跳过)"
            if _sh.which("git"):
                slot_env = slot_watchdog.build_slot_process_env(slot, slots_dir=slots_dir)
                git_res = platform_util.run_quiet(["git", "config", "--global", "--list"], env=slot_env, timeout=6)
                bad_git = [ln.strip() for ln in git_res.stdout.splitlines() if any(k in ln.lower() for k in ("user.", "proxy", "url."))]
                git_note = "隔离干净" if not bad_git else str(bad_git[:2])
            fw = slot_guard.check_slot_firewall(sid, port, slots_dir)
            return (len(bad_git) == 0 and fw["ok"]), f"防火墙={fw['summary']} ({fw['covered']}/{fw['total']}) | Git={git_note}"

        def _a11():
            live = query_slot_live_connections(sid, port, slots_dir)
            det = f"活跃进程={live['total_procs']} (安全连:{port}={live['established_safe']}, 异常={live['unsafe_count']}, UDP={live['udp_count']})" if live["running"] else "当前未启动(空闲零外连)"
            return live["ok"], det

        checks = [
            ("1. 旧 Claude 残留与未受保护快捷方式审计", _a1),
            ("2. 内置 Code 占位、Cowork 禁用与 MCP 代理自愈", _a2),
            ("3. 遥测熔断、env 自愈与防越权红线", _a3),
            ("4. OAuth 脏浏览器拦截器校验", _a4),
            ("5. claude:// 协议路由状态", _a5),
            ("6. 系统时区 / 区域 vs 出口地理一致性", _a6),
            ("7. 双栈 IPv4/IPv6 防泄露与 48h IP 追踪", _a7),
            ("8. Anthropic 官方端点 TLS 与无 CF 拦截", _a8),
            ("9. 子进程代理继承防漏实测", _a9),
            ("10. 内核防火墙补集锁 & 全局 Git 审计", _a10),
            ("11. 实时 TCP/UDP 抓流审计", _a11),
        ]
        items, passed = [], 0
        for name, fn in checks:
            try:
                ok, detail = fn()
            except Exception as exc:
                ok, detail = False, f"异常: {exc}"
            if ok:
                passed += 1
            items.append({"name": name, "title": name, "ok": bool(ok), "detail": str(detail)})
        return {"ok": passed == len(items), "passed": passed, "total": len(items), "slot_id": sid, "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"), "items": items}
    finally:
        if temp_proxy is not None:
            temp_proxy.shutdown_and_sever()
        if temp_thread is not None:
            temp_thread.join(timeout=2.0)
        if temp_mihomo is not None:
            temp_mihomo.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description="SBClaude internal audit helper")
    parser.add_argument("--probe-env-proxy", action="store_true")
    parser.add_argument("--out-file", default="")
    args = parser.parse_args()
    if args.probe_env_proxy:
        return _run_proxy_probe_worker(args.out_file)
    return 0


if __name__ == "__main__":
    sys.exit(main())
