"""Cross-platform native Desktop App packager for SBClaude (Windows .zip + macOS .dmg).

Produces a zero-Python-required standalone desktop application wrapping the exact
same SBClaude core & v2.1 UI inside a native OS WebView2 (Windows) / WKWebView (macOS).
"""

from __future__ import annotations

import os
import platform
import plistlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST_DIR = os.path.join(REPO_ROOT, "dist")
BUILD_DIR = os.path.join(REPO_ROOT, "build")

CORE_HIDDEN_IMPORTS = [
    "config",
    "env_cleaner",
    "panel_server",
    "platform_util",
    "secret_store",
    "slot_account",
    "slot_audit",
    "slot_browser_fp",
    "slot_guard",
    "slot_mihomo",
    "slot_proxy",
    "slot_watchdog",
    "subscription_store",
    "template_downloader",
    "webview",
]


def _run(cmd: list[str], cwd: str = REPO_ROOT, timeout: int | None = None) -> None:
    print("[BUILD]", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, check=True, timeout=timeout)


def _inject_macos_url_scheme(info_plist_path: str) -> None:
    """Register `claude://` CFBundleURLTypes in SBClaude.app/Contents/Info.plist for native macOS smart URI routing."""
    if not os.path.isfile(info_plist_path):
        return
    with open(info_plist_path, "rb") as f:
        plist = plistlib.load(f)
    url_types = list(plist.get("CFBundleURLTypes") or [])
    has_claude = any(
        isinstance(entry, dict) and "claude" in [str(s).lower() for s in (entry.get("CFBundleURLSchemes") or [])]
        for entry in url_types
    )
    if not has_claude:
        url_types.append({
            "CFBundleTypeRole": "Viewer",
            "CFBundleURLName": "com.sbclaude.claude-uri",
            "CFBundleURLSchemes": ["claude"],
        })
        plist["CFBundleURLTypes"] = url_types
        with open(info_plist_path, "wb") as f:
            plistlib.dump(plist, f)


def _generate_macos_icns(png_path: str, out_icns: str) -> str:
    """Convert assets/claudeguard.png into a crisp macOS .icns using built-in sips + iconutil."""
    with tempfile.TemporaryDirectory(prefix="sbclaude-icns-") as tmp:
        iconset = os.path.join(tmp, "SBClaude.iconset")
        os.makedirs(iconset, exist_ok=True)
        for sz in (16, 32, 128, 256, 512):
            _run(["sips", "-z", str(sz), str(sz), png_path, "--out", os.path.join(iconset, f"icon_{sz}x{sz}.png")])
            sz2 = sz * 2
            _run(["sips", "-z", str(sz2), str(sz2), png_path, "--out", os.path.join(iconset, f"icon_{sz}x{sz}@2x.png")])
        _run(["iconutil", "-c", "icns", iconset, "-o", out_icns])
    return out_icns


def _run_self_test_exe(built_exe: str, cwd: str) -> None:
    try:
        _run([built_exe, "--internal-self-test"], cwd=cwd, timeout=60)
    except subprocess.CalledProcessError:
        crash_candidates = [
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "SBClaude", "panel-crash.log"),
            os.path.expanduser("~/Library/Application Support/SBClaude/panel-crash.log"),
        ]
        for lp in crash_candidates:
            if lp and os.path.isfile(lp):
                print(f"[SELF-TEST CRASH LOG] {lp}:", flush=True)
                try:
                    with open(lp, "r", encoding="utf-8", errors="replace") as f:
                        print(f.read()[-4000:], flush=True)
                except OSError:
                    pass
        raise


def build_app() -> str:
    is_win = sys.platform == "win32"
    is_mac = sys.platform == "darwin"
    sep = ";" if is_win else ":"

    os.makedirs(BUILD_DIR, exist_ok=True)
    os.makedirs(DIST_DIR, exist_ok=True)

    icon_arg: list[str] = []
    if is_win:
        ico = os.path.join(REPO_ROOT, "assets", "claudeguard.ico")
        if os.path.isfile(ico):
            icon_arg = ["--icon", ico]
    elif is_mac:
        png = os.path.join(REPO_ROOT, "assets", "claudeguard.png")
        icns_out = os.path.join(BUILD_DIR, "SBClaude.icns")
        if os.path.isfile(png):
            _generate_macos_icns(png, icns_out)
            icon_arg = ["--icon", icns_out]

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--windowed",
        "--onedir",
        "--name", "SBClaude",
        "--paths", os.path.join(REPO_ROOT, "core"),
        "--collect-submodules", "webview",
        "--collect-data", "webview",
        "--add-data", f"{os.path.join(REPO_ROOT, 'ui')}{sep}ui",
        "--add-data", f"{os.path.join(REPO_ROOT, 'assets')}{sep}assets",
        "--add-data", f"{os.path.join(REPO_ROOT, 'scripts')}{sep}scripts",
        "--add-data", f"{os.path.join(REPO_ROOT, 'examples')}{sep}examples",
        *icon_arg,
    ]
    if is_mac:
        cmd.extend(["--osx-bundle-identifier", "com.sbclaude.desktop"])
    for mod in CORE_HIDDEN_IMPORTS:
        cmd.extend(["--hidden-import", mod])
    cmd.append(os.path.join(REPO_ROOT, "desktop_app.py"))

    _run(cmd)

    # Post-build headless self-test on the REAL frozen binary!
    if is_win:
        built_dir = os.path.join(DIST_DIR, "SBClaude")
        built_exe = os.path.join(built_dir, "SBClaude.exe")
        _run_self_test_exe(built_exe, cwd=built_dir)
        # Include README.md & LICENSE beside SBClaude.exe
        for doc in ("README.md", "LICENSE"):
            src = os.path.join(REPO_ROOT, doc)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(built_dir, doc))
        arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
        out_zip = os.path.join(DIST_DIR, f"SBClaude-Windows-{arch}.zip")
        with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(built_dir):
                for fn in files:
                    full = os.path.join(root, fn)
                    rel = os.path.relpath(full, DIST_DIR)
                    zf.write(full, rel)
        print(f"[OK] Windows Desktop App package created: {out_zip}", flush=True)
        return out_zip

    if is_mac:
        app_bundle = os.path.join(DIST_DIR, "SBClaude.app")
        _inject_macos_url_scheme(os.path.join(app_bundle, "Contents", "Info.plist"))
        built_exe = os.path.join(app_bundle, "Contents", "MacOS", "SBClaude")
        _run_self_test_exe(built_exe, cwd=DIST_DIR)
        arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
        out_dmg = os.path.join(DIST_DIR, f"SBClaude-macOS-{arch}.dmg")
        with tempfile.TemporaryDirectory(prefix="sbclaude-dmg-") as dmg_stage:
            shutil.copytree(app_bundle, os.path.join(dmg_stage, "SBClaude.app"), symlinks=True)
            os.symlink("/Applications", os.path.join(dmg_stage, "Applications"))
            _run([
                "hdiutil", "create",
                "-volname", "SBClaude",
                "-srcfolder", dmg_stage,
                "-ov", "-format", "UDZO",
                out_dmg,
            ])
        print(f"[OK] macOS Desktop App DMG created: {out_dmg}", flush=True)
        return out_dmg

    raise RuntimeError(f"Unsupported packaging platform: {sys.platform}")


if __name__ == "__main__":
    build_app()
