param(
    [switch]$TakeoverUnprotected,
    [string]$AppExe = "",
    [string]$DataRoot = ""
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$bundleRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$workRoot = if ($DataRoot) { $DataRoot } else { $bundleRoot }
$iconPath = Join-Path $bundleRoot "assets\claudeguard.ico"
$panelVbs = Join-Path $bundleRoot "启动-Claude保护台.vbs"
$desktopVbs = Join-Path $scriptDir "Launch-Desktop-Silent.vbs"
$desktopDir = [Environment]::GetFolderPath('Desktop')
$wscriptExe = Join-Path $env:WINDIR "System32\wscript.exe"

$useFrozenApp = ($AppExe -and (Test-Path -LiteralPath $AppExe))
if (-not $useFrozenApp -and -not (Test-Path -LiteralPath $panelVbs)) {
    Write-Error "缺少启动脚本: $panelVbs"
    exit 1
}

$ws = New-Object -ComObject WScript.Shell

function New-GuardShortcut([string]$lnkPath, [string]$targetPath, [string]$argStr, [string]$desc) {
    $sc = $ws.CreateShortcut($lnkPath)
    $sc.TargetPath = $targetPath
    $sc.Arguments = $argStr
    $sc.WorkingDirectory = $workRoot
    $sc.Description = $desc
    if (Test-Path -LiteralPath $iconPath) {
        $sc.IconLocation = "$iconPath,0"
    } elseif ($useFrozenApp) {
        $sc.IconLocation = "$AppExe,0"
    }
    $sc.Save()
}

$panelLnk = Join-Path $desktopDir "Claude 网络保护台.lnk"
$appLnk = Join-Path $desktopDir "Claude 桌面版 (安全防护).lnk"

if ($useFrozenApp) {
    New-GuardShortcut $panelLnk $AppExe "" "SBClaude 原生桌面保护台（免装 Python）"
    New-GuardShortcut $appLnk $AppExe "--internal-slot_watchdog --launch-default" "通过 SBClaude 6 维门禁安全启动 Claude 桌面版（无黑框）"
} else {
    New-GuardShortcut $panelLnk $wscriptExe "`"$panelVbs`"" "SBClaude 本地安全网络保护控制台（无黑框）"
    New-GuardShortcut $appLnk $wscriptExe "`"$desktopVbs`"" "通过 SBClaude 6 维门禁安全启动 Claude 桌面版（无黑框）"
}

Write-Output "[OK] 已生成桌面图标: $panelLnk"
Write-Output "[OK] 已生成桌面图标: $appLnk"

if ($TakeoverUnprotected) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $backupDir = Join-Path $workRoot "backup-shortcuts\$stamp"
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
                        if ($useFrozenApp) {
                            New-GuardShortcut $lnk $AppExe "--internal-slot_watchdog --launch-default" "已由 SBClaude 自动接管为受保护安全启动入口"
                        } else {
                            New-GuardShortcut $lnk $wscriptExe "`"$desktopVbs`"" "已由 SBClaude 自动接管为受保护安全启动入口"
                        }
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
