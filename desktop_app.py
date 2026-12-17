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
        server = ThreadingHTTPServer((host, port), panel_server.make_handler(state))
        threading.Thread(target=server.serve_forever, daemon=True).start()

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if _is_sbclaude_listening(host, port):
                break
            time.sleep(0.1)

    try:
        import webview  # type: ignore[import-not-found]
        webview.create_window(
            "SBClaude · 本地安全网络工作台",
            url=url,
            width=1340,
            height=860,
            min_size=(960, 660),
            background_color="#F5F7FA",
        )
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
