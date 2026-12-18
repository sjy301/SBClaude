"""Legacy Claude residue scanner, safe archiver, and unprotected shortcut detector.

Helps new users clean up old unprotected Claude Desktop / CLI traces and route
legacy shortcuts to SBClaude safely — ALWAYS archives instead of deleting!
"""

from __future__ import annotations

import os
import shutil
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import platform_util


def _is_legacy_dot_claude_clean(dot_claude: str) -> bool:
    if not os.path.exists(dot_claude):
        return True
    if not os.path.isdir(dot_claude):
        return False
    allowed_files = {"keybindings.json", "settings.json", "settings.json.bak"}
    allowed_empty_dirs = {
        "file-history", "paste-cache", "plans", "projects",
        "session-env", "shell-snapshots", "tasks", "todos", "transcripts",
    }
    try:
        for name in os.listdir(dot_claude):
            low = name.lower()
            full = os.path.join(dot_claude, name)
            if low == "skills" and os.path.isdir(full):
                continue
            if low in allowed_files and os.path.isfile(full):
                continue
            if low == "history.jsonl" and os.path.isfile(full) and os.path.getsize(full) == 0:
                continue
            if low in allowed_empty_dirs and os.path.isdir(full):
                if not any(files for _, _, files in os.walk(full)):
                    continue
            return False
        return True
    except OSError:
        return False


def scan_unprotected_shortcuts() -> list[dict]:
    """Find unprotected official Claude .lnk shortcuts on Windows Desktop & Start Menu."""
    if not platform_util.IS_WINDOWS:
        return []
    ps = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ws = New-Object -ComObject WScript.Shell
$roots = @(
  [Environment]::GetFolderPath('Desktop'),
  [Environment]::GetFolderPath('CommonDesktopDirectory'),
  (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
foreach ($dir in $roots) {
  Get-ChildItem -LiteralPath $dir -Recurse -Filter '*Claude*.lnk' -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $sc = $ws.CreateShortcut($_.FullName)
      $tgt = [string]$sc.TargetPath
      $args = [string]$sc.Arguments
      $combined = ($tgt + ' ' + $args).ToLowerInvariant()
      if ($combined -notlike '*sbclaude*' -and $combined -notlike '*launch-desktop-silent*' -and $combined -notlike '*panel_server*' -and $combined -notlike '*slot_watchdog*') {
        if ($tgt.ToLowerInvariant() -like '*claude*' -or $tgt.ToLowerInvariant() -like '*anthropic*') {
          Write-Output ('LNK|' + $_.FullName + '|' + $tgt)
        }
      }
    } catch {}
  }
}
"""
    try:
        res = platform_util.run_quiet(["powershell.exe", "-NoProfile", "-Command", ps], timeout=10)
    except Exception:
        return []
    found: list[dict] = []
    for ln in res.stdout.splitlines():
        if ln.startswith("LNK|"):
            parts = ln.split("|", 2)
            if len(parts) == 3:
                found.append({"path": parts[1], "target": parts[2], "name": os.path.basename(parts[1])})
    return found


def _find_unshielded_global_claude_bins(slots_root: str = config.SLOTS_DIR) -> list[str]:
    """Find any global `claude` binaries on PATH (npm/brew/local) outside SBClaude slots/."""
    found: list[str] = []
    seen: set[str] = set()
    slots_abs = os.path.normcase(os.path.abspath(slots_root))
    cli_tpl_abs = os.path.normcase(os.path.abspath(config.DEFAULT_CLI_SOURCE))

    def _add(p: str) -> None:
        if not p or not os.path.isfile(p):
            return
        norm = os.path.normcase(os.path.abspath(p))
        if norm in seen or norm.startswith(slots_abs + os.sep) or norm.startswith(cli_tpl_abs + os.sep):
            return
        seen.add(norm)
        found.append(os.path.abspath(p))

    for name in ("claude", "claude.exe", "claude.cmd", "claude.ps1"):
        hit = shutil.which(name)
        if hit:
            _add(hit)
    if platform_util.IS_WINDOWS:
        npm_dir = os.path.join(os.environ.get("APPDATA", ""), "npm")
        for fn in ("claude", "claude.cmd", "claude.ps1"):
            _add(os.path.join(npm_dir, fn))
    elif platform_util.IS_MACOS:
        for p in ("/opt/homebrew/bin/claude", "/usr/local/bin/claude"):
            _add(p)
    return found


def scan_legacy_residue(
    *,
    home_dir: str | None = None,
    local_appdata: str | None = None,
    roaming_appdata: str | None = None,
    check_system: bool = True,
) -> dict:
    """Scan host OS for unprotected legacy Claude Desktop / CLI files, MSIX apps, and shortcuts."""
    home = home_dir or os.path.expanduser("~")
    items: list[dict] = []

    if platform_util.IS_WINDOWS:
        local = local_appdata if local_appdata is not None else os.environ.get("LOCALAPPDATA", "")
        roaming = roaming_appdata if roaming_appdata is not None else os.environ.get("APPDATA", "")
        candidates = [
            ("旧 CLI 身份文件", os.path.join(home, ".claude.json")),
            ("旧 CLI 二进制", os.path.join(home, ".local", "bin", "claude.exe")),
            ("旧 CLI 共享数据", os.path.join(home, ".local", "share", "claude")),
            ("旧 CLI 状态数据", os.path.join(home, ".local", "state", "claude")),
            ("默认桌面 Roaming 数据", os.path.join(roaming, "Claude")),
            ("默认桌面 Local 数据", os.path.join(local, "Claude")),
            ("默认桌面 Claude-Data", os.path.join(local, "Claude-Data")),
            ("官方安装目录 AnthropicClaude", os.path.join(local, "AnthropicClaude")),
            ("Squirrel 更新缓存", os.path.join(local, "SquirrelTemp")),
        ]
        for label, p in candidates:
            if p and os.path.exists(p):
                items.append({"label": label, "path": p, "kind": "dir" if os.path.isdir(p) else "file"})
        dot_claude = os.path.join(home, ".claude")
        if not _is_legacy_dot_claude_clean(dot_claude):
            items.append({"label": "旧 ~/.claude 会话残留", "path": dot_claude, "kind": "dir"})

        msix_pkgs: list[str] = []
        shortcuts: list[dict] = []
        if check_system:
            for gbin in _find_unshielded_global_claude_bins():
                if not any(os.path.normcase(it["path"]) == os.path.normcase(gbin) for it in items):
                    items.append({"label": "全局 PATH 未受保护 claude 命令（普通终端误敲会裸连）", "path": gbin, "kind": "file"})
            try:
                r = platform_util.run_quiet(
                    ["powershell.exe", "-NoProfile", "-Command", "(Get-AppxPackage *Claude*).PackageFullName"],
                    timeout=8,
                )
                msix_pkgs = [x.strip() for x in r.stdout.splitlines() if x.strip()]
            except Exception:
                pass
            shortcuts = scan_unprotected_shortcuts()
        return {
            "ok": (len(items) == 0) and (len(msix_pkgs) == 0) and (len(shortcuts) == 0),
            "clean_files": len(items) == 0,
            "items": items,
            "msix_packages": msix_pkgs,
            "unprotected_shortcuts": shortcuts,
            "summary": "系统环境纯净，无旧 Claude 残留" if (not items and not msix_pkgs and not shortcuts)
            else f"发现 {len(items)} 处旧目录/文件、{len(msix_pkgs)} 个 Store 包、{len(shortcuts)} 个未受保护快捷方式",
        }

    # macOS / POSIX legacy paths
    candidates = [
        ("旧 CLI 身份文件", os.path.join(home, ".claude.json")),
        ("旧 CLI 二进制", os.path.join(home, ".local", "bin", "claude")),
        ("macOS 官方未保护桌面程序", "/Applications/Claude.app"),
        ("macOS 用户目录未保护桌面程序", os.path.join(home, "Applications", "Claude.app")),
        ("macOS 桌面数据目录", os.path.join(home, "Library", "Application Support", "Claude")),
        ("macOS 桌面缓存", os.path.join(home, "Library", "Caches", "com.anthropic.claudefordesktop")),
        ("macOS ShipIt 更新缓存", os.path.join(home, "Library", "Caches", "com.anthropic.claudefordesktop.ShipIt")),
    ]
    for label, p in candidates:
        if os.path.exists(p):
            items.append({"label": label, "path": p, "kind": "dir" if os.path.isdir(p) else "file"})
    dot_claude = os.path.join(home, ".claude")
    if not _is_legacy_dot_claude_clean(dot_claude):
        items.append({"label": "旧 ~/.claude 会话残留", "path": dot_claude, "kind": "dir"})
    if check_system:
        for gbin in _find_unshielded_global_claude_bins():
            if not any(os.path.normcase(it["path"]) == os.path.normcase(gbin) for it in items):
                items.append({"label": "全局 PATH 未受保护 claude 命令（普通终端误敲会裸连）", "path": gbin, "kind": "file"})

    return {
        "ok": len(items) == 0,
        "clean_files": len(items) == 0,
        "items": items,
        "msix_packages": [],
        "unprotected_shortcuts": [],
        "summary": "系统环境纯净，无旧 Claude 残留" if not items else f"发现 {len(items)} 处旧 Claude 残留",
    }


def archive_legacy_residue(
    paths_to_archive: list[str],
    *,
    archive_parent: str = config.REPO_ROOT,
) -> dict:
    """Safely move legacy Claude files/dirs into cleanup-archive-<stamp>/ (NEVER permanently deletes)."""
    stamp = time.strftime("%Y%m%d-%H%M%S")
    archive_dir = os.path.join(archive_parent, f"cleanup-archive-{stamp}-{uuid.uuid4().hex[:6]}")
    moved: list[dict] = []
    errors: list[str] = []

    for idx, src in enumerate(paths_to_archive):
        if not src or not os.path.exists(src):
            continue
        os.makedirs(archive_dir, exist_ok=True)
        base = os.path.basename(src.rstrip("\\/")) or f"item-{idx}"
        dst = os.path.join(archive_dir, f"{idx:02d}-{base}")
        try:
            shutil.move(src, dst)
            moved.append({"from": src, "to": dst})
        except Exception as exc:
            errors.append(f"{src}: {exc}")

    return {
        "ok": len(errors) == 0,
        "archive_dir": archive_dir if moved else "",
        "moved": moved,
        "errors": errors,
    }
