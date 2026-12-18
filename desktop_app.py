"""SBClaude Native Desktop App entrypoint (Windows Edge WebView2 / macOS WKWebView).

Also serves as the single-binary internal worker dispatcher when packaged via PyInstaller:
  - `SBClaude --internal-slot_watchdog ...` -> runs per-slot watchdog headlessly
  - `SBClaude --internal-panel_server ...`  -> runs headless background panel (autostart)
  - `SBClaude --internal-self-test`         -> automated CI smoke test verifying bundled UI/API/scripts
  - `SBClaude` (default)                    -> embeds local 127.0.0.1:18865 server + opens native desktop window
"""

from __future__ import annotations

import http.client
from http.server import ThreadingHTTPServer
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import traceback

if getattr(sys, "frozen", False):
    _BUNDLE = str(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(sys.executable))))
    _CORE_DIR = os.path.join(_BUNDLE, "core")
else:
    _CORE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "core")

if _CORE_DIR not in sys.path:
    sys.path.insert(0, _CORE_DIR)

import config
import panel_server
import platform_util
import slot_audit
import slot_browser_fp
import slot_guard
import slot_watchdog


def _safe_write(stream, msg: str) -> None:
    if stream is not None:
        try:
            stream.write(msg)
            stream.flush()
        except Exception:
            pass


def run_self_test() -> int:
    """Headless post-build smoke test verifying bundled assets, scripts, and live HTTP workbench."""
    required_files = [
        os.path.join(config.UI_DIR, "index.html"),
        os.path.join(config.UI_DIR, "app.css"),
        os.path.join(config.UI_DIR, "app.js"),
        os.path.join(config.ASSETS_DIR, "claudeguard.png"),
        os.path.join(config.EXAMPLES_DIR, "clash-verge", "Script.js"),
        config.WIN_FW_SCRIPT if platform_util.IS_WINDOWS else config.MAC_PF_SCRIPT,
    ]
    missing = [p for p in required_files if not os.path.isfile(p)]
    if missing:
        _safe_write(sys.stderr, f"[SELF-TEST FAIL] Missing bundled resources: {missing}\n")
        return 2

    with tempfile.TemporaryDirectory(prefix="sbclaude-selftest-") as tmp:
        state = panel_server.PanelState(os.path.join(tmp, "slots.json"), os.path.join(tmp, "slots"), 0)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), panel_server.make_handler(state))
        port = srv.server_address[1]
        state.port = port
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            for ep in ("/", "/ui/app.css", "/ui/app.js", "/api/health", "/api/overview", "/api/routes/overview"):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
                c.request("GET", ep)
                r = c.getresponse()
                body = r.read()
                c.close()
                if r.status != 200 or len(body) < 16:
                    _safe_write(sys.stderr, f"[SELF-TEST FAIL] {ep} -> HTTP {r.status} ({len(body)}B)\n")
                    return 3
            _safe_write(
                sys.stdout,
                f"[SELF-TEST OK] edition={'app' if config.IS_FROZEN else 'lite'} "
                f"bundle={config.BUNDLE_DIR} data={config.DATA_ROOT}\n",
            )
            return 0
        finally:
            srv.shutdown()
            srv.server_close()


def _is_sbclaude_listening(host: str, port: int) -> bool:
    if not slot_guard.is_local_port_open(port, host=host, timeout=0.35):
        return False
    try:
        c = http.client.HTTPConnection(host, port, timeout=1.5)
        c.request("GET", "/api/health")
        r = c.getresponse()
        ok = r.status == 200 and json.loads(r.read(512).decode("utf-8", errors="ignore")).get("app") == "SBClaude"
        c.close()
        return ok
    except Exception:
        return False


def _handle_incoming_claude_uri_in_app(uri: str, state: panel_server.PanelState | None) -> None:
    """Handle macOS GURL `claude://` event directly inside the running SBClaude desktop process."""
    try:
        clean_uri = slot_watchdog.validate_claude_uri(uri)
    except Exception:
        return
    if state is None:
        # Panel is hosted in another process -> hand off via slot_watchdog CLI router
        try:
            subprocess.Popen(
                platform_util.build_internal_cmd("slot_watchdog", ["--launch-default", "--uri", clean_uri]),
                cwd=config.DATA_ROOT,
            )
        except Exception:
            pass
        return
    try:
        all_s = state.store.list_slots()
        default_slot = state.store.get_default_slot(prefs_path=state.prefs_json)
        default_id = default_slot["id"] if default_slot else (all_s[0]["id"] if all_s else "")
        fg_slot = slot_watchdog.detect_foreground_browser_slot(all_s, state.slots_dir)
        decision = slot_watchdog.decide_claude_uri_route(
            all_s,
            slots_dir=state.slots_dir,
            default_slot_id=default_id,
            fg_browser_slot=fg_slot,
        )
        act = decision.get("action")
        if act == "auto_deliver":
            target = state.store.get(str(decision.get("slot_id") or ""))
            if target:
                slot_watchdog.deliver_claude_uri(target, clean_uri, state.slots_dir)
                return
        elif act == "auto_launch":
            target = state.store.get(str(decision.get("slot_id") or ""))
            if target:
                try:
                    panel_server._start_slot_desktop(state, target, uri_arg=clean_uri)
                    return
                except Exception:
                    pass
        # Multi-slot ambiguity or gate blocked -> stage directly in RAM (zero disk touch!) and bring window to front
        state.set_pending_uri_direct(clean_uri, decision)
        slot_watchdog.focus_panel_window()
    except Exception:
        pass


def _install_macos_gurl_handler(on_uri_cb) -> None:
    """Register macOS NSAppleEventManager GURL handler (no-op if PyObjC unavailable)."""
    if not platform_util.IS_MACOS:
        return
    try:
        import objc  # type: ignore[import-not-found]
        from Foundation import NSAppleEventManager, NSObject  # type: ignore[import-not-found]

        kInternetEventClass = 0x4755524C  # 'GURL'
        kAEGetURL = 0x4755524C            # 'GURL'
        keyDirectObject = 0x2D2D2D2D      # '----'

        class _SBClaudeGURLHandler(NSObject):
            def handleGetURLEvent_withReplyEvent_(self, event, _reply):
                try:
                    desc = event.paramDescriptorForKeyword_(keyDirectObject)
                    url_str = str(desc.stringValue() or "") if desc is not None else ""
                    if url_str.lower().startswith("claude://"):
                        threading.Thread(target=on_uri_cb, args=(url_str,), daemon=True).start()
                except Exception:
                    pass

        handler = _SBClaudeGURLHandler.alloc().init()
        mgr = NSAppleEventManager.sharedAppleEventManager()
        mgr.setEventHandler_andSelector_forEventClass_andEventID_(
            handler,
            objc.selector(handler.handleGetURLEvent_withReplyEvent_, signature=b"v@:@@"),
            kInternetEventClass,
            kAEGetURL,
        )
        # Keep strong reference alive for process lifetime
        globals()["_MACOS_GURL_HANDLER_REF"] = handler
    except Exception:
        pass


def launch_desktop_gui() -> int:
    host, port = config.PANEL_HOST, config.PANEL_PORT
    url = f"http://{host}:{port}/"

    server: ThreadingHTTPServer | None = None
    state: panel_server.PanelState | None = None

    if not _is_sbclaude_listening(host, port):
        if slot_guard.is_local_port_open(port, host=host, timeout=0.35):
            msg = f"端口 {host}:{port} 已被其他程序占用，请关闭占用程序后再启动 SBClaude。"
            if platform_util.IS_WINDOWS:
                import ctypes
                ctypes.windll.user32.MessageBoxW(None, msg, "SBClaude 端口冲突", 0x10)
            elif platform_util.IS_MACOS:
                try:
                    subprocess.run(
                        ["osascript", "-e", 'on run argv\ndisplay alert "SBClaude 端口冲突" message (item 1 of argv) as critical\nend run', "--", msg],
                        timeout=8,
                    )
                except Exception:
                    pass
            else:
                _safe_write(sys.stderr, msg + "\n")
            return 1

        state = panel_server.PanelState(config.SLOTS_JSON, config.SLOTS_DIR, port)
        threading.Thread(target=panel_server._rogue_hunter_loop, args=(state,), daemon=True).start()
        threading.Thread(target=panel_server._periodic_audit_loop, args=(state,), daemon=True).start()
        server = panel_server._DaemonThreadingHTTPServer((host, port), panel_server.make_handler(state))
        threading.Thread(target=server.serve_forever, daemon=True).start()

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if _is_sbclaude_listening(host, port):
                break
            time.sleep(0.1)

    try:
        import webview  # type: ignore[import-not-found]
        win = webview.create_window(
            "SBClaude · 本地安全网络工作台",
            url=url,
            width=1340,
            height=860,
            min_size=(960, 660),
            background_color="#F5F7FA",
        )

        def _confirm_close_if_busy():
            if state is None:
                return True
            with state.lock:
                busy_job = bool(state.dl_state.get("running") or state.cli_dl_state.get("running") or state.upgrade_state.get("running"))
                running_cnt = int(getattr(state, "last_running_slots_count", 0) or 0)
            if not busy_job and running_cnt <= 0:
                return True
            reasons = []
            if busy_job:
                reasons.append("客户端安全下载/升级任务仍在进行中")
            if running_cnt > 0:
                reasons.append(f"仍有 {running_cnt} 个隔离槽位运行中（关闭窗口将停止后台游离进程猎手）")
            prompt = "确定退出 SBClaude 保护台？\n\n• " + "\n• ".join(reasons)
            if platform_util.IS_WINDOWS:
                import ctypes
                # MB_YESNO (0x04) | MB_ICONWARNING (0x30) | MB_DEFBUTTON2 (0x100) | MB_SETFOREGROUND (0x10000) | MB_TOPMOST (0x40000)
                return ctypes.windll.user32.MessageBoxW(None, prompt, "确认退出 SBClaude", 0x50134) == 6
            if platform_util.IS_MACOS:
                try:
                    res = subprocess.run(
                        [
                            "osascript",
                            "-e", "on run argv",
                            "-e", "activate",
                            "-e", 'display dialog (item 1 of argv) buttons {"取消", "仍要退出"} default button "取消" with icon caution with title "确认退出 SBClaude"',
                            "-e", "end run",
                            "--", prompt,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    return res.returncode == 0 and "仍要退出" in (res.stdout or "")
                except Exception:
                    # Fail-safe: on timeout or osascript error, cancel close instead of silently killing active protection!
                    return False
            return True

        try:
            win.events.closing += _confirm_close_if_busy
        except Exception:
            pass
        if platform_util.IS_MACOS:
            _install_macos_gurl_handler(lambda u: _handle_incoming_claude_uri_in_app(u, state))
        webview.start(private_mode=False)
    except Exception:
        # Graceful fallback if OS WebView2/WKWebView runtime is unavailable: hand off cleanly to background panel + browser
        if state is not None:
            state.stop_bg.set()
        if server is not None:
            server.shutdown()
            server.server_close()
            server = None
            state = None
        kwargs: dict = {"cwd": config.DATA_ROOT}
        if platform_util.IS_WINDOWS:
            kwargs["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        try:
            subprocess.Popen(platform_util.build_internal_cmd("panel_server", ["--browser"]), **kwargs)
        except Exception:
            platform_util.open_app_window(url)
    finally:
        if state is not None:
            state.stop_bg.set()
        if server is not None:
            server.shutdown()
            server.server_close()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "--internal-self-test":
        return run_self_test()
    if args and args[0] == "--internal-slot_watchdog":
        sys.argv = [sys.argv[0], *args[1:]]
        return slot_watchdog.main()
    if args and args[0] == "--internal-slot_audit":
        sys.argv = [sys.argv[0], *args[1:]]
        return slot_audit.main()
    if args and args[0] == "--internal-slot_browser_fp":
        sys.argv = [sys.argv[0], *args[1:]]
        return slot_browser_fp.main()
    if args and args[0] == "--internal-panel_server":
        sys.argv = [sys.argv[0], *args[1:]]
        return panel_server.main()
    for a in args:
        if isinstance(a, str) and a.lower().startswith("claude://"):
            sys.argv = [sys.argv[0], "--launch-default", "--uri", a]
            return slot_watchdog.main()
    return launch_desktop_gui()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as _exc:
        _crash = os.path.join(config.DATA_ROOT, "panel-crash.log")
        try:
            os.makedirs(os.path.dirname(_crash), exist_ok=True)
            with open(_crash, "a", encoding="utf-8") as _f:
                _f.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] DESKTOP APP FATAL:\n{traceback.format_exc()}\n")
        except OSError:
            pass
        _safe_write(sys.stderr, f"SBClaude 启动异常: {_exc}\n")
        sys.exit(1)
