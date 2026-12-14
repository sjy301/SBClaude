﻿param(
    [switch]$TakeoverUnprotected
)

$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$iconPath = Join-Path $repoRoot "assets\claudeguard.ico"
$panelVbs = Join-Path $repoRoot "启动-Claude保护台.vbs"
$desktopVbs = Join-Path $scriptDir "Launch-Desktop-Silent.vbs"
$desktopDir = [Environment]::GetFolderPath('Desktop')
$wscriptExe = Join-Path $env:WINDIR "System32\wscript.exe"

if (-not (Test-Path -LiteralPath $panelVbs)) {
    Write-Error "缺少启动脚本: $panelVbs"
    exit 1
}

$ws = New-Object -ComObject WScript.Shell

function New-GuardShortcut([string]$lnkPath, [string]$vbsTarget, [string]$desc) {
    $sc = $ws.CreateShortcut($lnkPath)
    $sc.TargetPath = $wscriptExe
    $sc.Arguments = "`"$vbsTarget`""
    $sc.WorkingDirectory = $repoRoot
    $sc.Description = $desc
    if (Test-Path -LiteralPath $iconPath) {
        $sc.IconLocation = "$iconPath,0"
    }
    $sc.Save()
}

$panelLnk = Join-Path $desktopDir "Claude 网络保护台.lnk"
$appLnk = Join-Path $desktopDir "Claude 桌面版 (安全防护).lnk"

New-GuardShortcut $panelLnk $panelVbs "SBClaude 本地安全网络保护控制台（无黑框）"
New-GuardShortcut $appLnk $desktopVbs "通过 SBClaude 6 维门禁安全启动 Claude 桌面版（无黑框）"

Write-Output "[OK] 已生成桌面图标: $panelLnk"
Write-Output "[OK] 已生成桌面图标: $appLnk"

if ($TakeoverUnprotected) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backupDir = Join-Path $repoRoot "backup-shortcuts\$stamp"
    $roots = @(
        $desktopDir,
        (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs")
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique

    $replaced = 0
    foreach ($dir in $roots) {
        Get-ChildItem -LiteralPath $dir -Recurse -Filter '*Claude*.lnk' -ErrorAction SilentlyContinue | ForEach-Object {
            $lnk = $_.FullName
            if ($lnk -eq $panelLnk -or $lnk -eq $appLnk) { return }
            try {
                $sc = $ws.CreateShortcut($lnk)
                $combined = (([string]$sc.TargetPath) + " " + ([string]$sc.Arguments)).ToLowerInvariant()
                if ($combined -notlike '*sbclaude*' -and $combined -notlike '*launch-desktop-silent*' -and $combined -notlike '*panel_server*' -and $combined -notlike '*slot_watchdog*') {
                    if ($sc.TargetPath.ToLowerInvariant() -like '*claude*' -or $sc.TargetPath.ToLowerInvariant() -like '*anthropic*') {
                        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
                        $bakPath = Join-Path $backupDir ("${replaced}_" + $_.Name)
                        Move-Item -LiteralPath $lnk -Destination $bakPath -Force
                        New-GuardShortcut $lnk $desktopVbs "已由 SBClaude 自动接管为受保护安全启动入口"
                        $replaced++
                        Write-Output "[Takeover] 已归档旧快捷方式并接管: $lnk -> $bakPath"
                    }
                }
            } catch {}
        }
    }
    Write-Output "[OK] 未受保护快捷方式接管完成，共处理 $replaced 个。"
}
exit 0
