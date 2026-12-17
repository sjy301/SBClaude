param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-z0-9][a-z0-9_-]{1,23}$')]
    [string]$SlotId,

    [Parameter(Mandatory = $true)]
    [ValidateRange(1024, 65535)]
    [int]$AllowedPort,

    [string]$SlotsDir = "",

    [switch]$RemoveOnly
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

# Verify Administrator privileges
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "必须以管理员权限运行 Apply-Firewall-Lock.ps1。"
    exit 1
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
if (-not $SlotsDir) {
    $SlotsDir = Join-Path $repoRoot "slots"
}

$slotRoot = Join-Path $SlotsDir $SlotId
$prefix = "SBClaude_${SlotId}_"

# Stop ONLY this slot's binaries (incl. helper/SSH/MCP exes under $slotRoot) before rotating firewall rules
foreach ($procName in @("cg-claude-$SlotId", "cg-claude-cli-$SlotId")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
$slotPrefix = ([IO.Path]::GetFullPath($slotRoot)).TrimEnd('\') + '\'
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ExecutablePath -and $_.ExecutablePath.StartsWith($slotPrefix, [System.StringComparison]::OrdinalIgnoreCase)
} | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}

# Remove ONLY this slot's SBClaude rules (never touches any unrelated firewall rules)
$slotRuleRegex = '^SBClaude_' + [regex]::Escape($SlotId) + '_Block_(PublicIPv4|AllIPv6|LoopbackUDP|LoopbackOtherPorts)_\d+_'
Get-NetFirewallRule -DisplayName "${prefix}Block_*" -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match $slotRuleRegex } |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
if ($RemoveOnly) {
    Write-Output "[SBClaude] 已移除槽位 $SlotId 的防火墙规则。"
    exit 0
}

# Ensure Windows Defender Firewall profiles are enabled
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -ErrorAction SilentlyContinue

# Discover all .exe files under desktop\, desktop-data\, bin\, env\, and profile\
$scanDirs = @(
    (Join-Path $slotRoot "desktop"),
    (Join-Path $slotRoot "desktop-data"),
    (Join-Path $slotRoot "bin"),
    (Join-Path $slotRoot "env"),
    (Join-Path $slotRoot "profile")
) | Where-Object { Test-Path -LiteralPath $_ }

$exes = @()
foreach ($d in $scanDirs) {
    $exes += Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.exe' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
}
$exes = $exes | Sort-Object -Unique

if (-not $exes -or $exes.Count -eq 0) {
    Write-Error "未在槽位 $SlotId 目录中找到任何 .exe 程序，请先下载桌面模板并初始化槽位。"
    exit 2
}

# Mathematical complement TCP ports: block 1..(AllowedPort-1) and (AllowedPort+1)..65535
$otherPorts = @()
if ($AllowedPort -gt 1) { $otherPorts += "1-$($AllowedPort - 1)" }
if ($AllowedPort -lt 65535) { $otherPorts += "$($AllowedPort + 1)-65535" }

$idx = 0
foreach ($exe in $exes) {
    $idx++
    $tag = "${idx}_$([IO.Path]::GetFileNameWithoutExtension($exe))"

    New-NetFirewallRule -DisplayName "${prefix}Block_PublicIPv4_${tag}" `
        -Direction Outbound -Action Block -Enabled True -Profile Any `
        -Program $exe -RemoteAddress @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255') | Out-Null

    New-NetFirewallRule -DisplayName "${prefix}Block_AllIPv6_${tag}" `
        -Direction Outbound -Action Block -Enabled True -Profile Any `
        -Program $exe -RemoteAddress '::/0' | Out-Null

    New-NetFirewallRule -DisplayName "${prefix}Block_LoopbackUDP_${tag}" `
        -Direction Outbound -Action Block -Enabled True -Profile Any `
        -Program $exe -Protocol UDP -RemoteAddress '127.0.0.0/8' | Out-Null

    New-NetFirewallRule -DisplayName "${prefix}Block_LoopbackOtherPorts_${tag}" `
        -Direction Outbound -Action Block -Enabled True -Profile Any `
        -Program $exe -Protocol TCP -RemoteAddress '127.0.0.0/8' -RemotePort $otherPorts | Out-Null
}

Write-Output "[SBClaude] 已为槽位 $SlotId 的 $($exes.Count) 个程序施加补集防火墙死锁（仅放行 127.0.0.1:$AllowedPort）。"
exit 0
