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

# Match BOTH legacy (`_1`) and generation-tagged (`_1_abc123_exe`) SBClaude rules for this slot ONLY
$slotRuleRegex = '^SBClaude_' + [regex]::Escape($SlotId) + '_Block_(PublicIPv4|AllIPv6|LoopbackUDP|LoopbackOtherPorts)_\d+(_|$)'
$existingRules = @(Get-NetFirewallRule -DisplayName "${prefix}Block_*" -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match $slotRuleRegex })

if ($RemoveOnly) {
    if ($existingRules.Count -gt 0) {
        $existingRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    }
    Write-Output "[SBClaude] 已移除槽位 $SlotId 的防火墙规则。"
    exit 0
}

# Discover all .exe files BEFORE modifying existing rules so empty/missing desktop never wipes locks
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
    Write-Error "未在槽位 $SlotId 目录中找到任何 .exe 程序，请先下载桌面模板并初始化槽位（原有规则未改动）。"
    exit 2
}

# Ensure Windows Defender Firewall profiles are enabled
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -ErrorAction SilentlyContinue

# Mathematical complement TCP ports: block 1..(AllowedPort-1) and (AllowedPort+1)..65535
$otherPorts = @()
if ($AllowedPort -gt 1) { $otherPorts += "1-$($AllowedPort - 1)" }
if ($AllowedPort -lt 65535) { $otherPorts += "$($AllowedPort + 1)-65535" }

# Atomic generation swap: create all new rules first, rollback partial rules by unique rule Name (immune to [] wildcards) on error
$gen = [Guid]::NewGuid().ToString('N').Substring(0, 6)
$createdIds = New-Object System.Collections.Generic.List[string]
try {
    $idx = 0
    foreach ($exe in $exes) {
        $idx++
        $safeBase = ([IO.Path]::GetFileNameWithoutExtension($exe) -replace '[^A-Za-z0-9._-]', '_')
        if ($safeBase.Length -gt 64) { $safeBase = $safeBase.Substring(0, 64) }
        $tag = "${idx}_${gen}_${safeBase}"

        $r1 = New-NetFirewallRule -DisplayName "${prefix}Block_PublicIPv4_${tag}" `
            -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Program $exe -RemoteAddress @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255')
        if ($r1 -and $r1.Name) { $createdIds.Add($r1.Name) }

        $r2 = New-NetFirewallRule -DisplayName "${prefix}Block_AllIPv6_${tag}" `
            -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Program $exe -RemoteAddress '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
        if ($r2 -and $r2.Name) { $createdIds.Add($r2.Name) }

        $r3 = New-NetFirewallRule -DisplayName "${prefix}Block_LoopbackUDP_${tag}" `
            -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Program $exe -Protocol UDP -RemoteAddress '127.0.0.0/8'
        if ($r3 -and $r3.Name) { $createdIds.Add($r3.Name) }

        $r4 = New-NetFirewallRule -DisplayName "${prefix}Block_LoopbackOtherPorts_${tag}" `
            -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Program $exe -Protocol TCP -RemoteAddress '127.0.0.0/8' -RemotePort $otherPorts
        if ($r4 -and $r4.Name) { $createdIds.Add($r4.Name) }
    }
} catch {
    foreach ($rid in $createdIds) {
        Remove-NetFirewallRule -Name $rid -ErrorAction SilentlyContinue
    }
    throw
}

if ($existingRules.Count -gt 0) {
    $existingRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

Write-Output "[SBClaude] 已为槽位 $SlotId 的 $($exes.Count) 个程序原子施加补集防火墙死锁（仅放行 127.0.0.1:$AllowedPort）。"
exit 0
