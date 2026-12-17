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

# Atomic generation swap: create all new rules first, rollback partial rules on error, remove old rules only after success
$gen = [Guid]::NewGuid().ToString('N').Substring(0, 6)
$createdNames = New-Object System.Collections.Generic.List[string]
try {
    $idx = 0
    foreach ($exe in $exes) {
        $idx++
        $tag = "${idx}_${gen}_$([IO.Path]::GetFileNameWithoutExtension($exe))"

        $n1 = "${prefix}Block_PublicIPv4_${tag}"
        New-NetFirewallRule -DisplayName $n1 `
            -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Program $exe -RemoteAddress @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255') | Out-Null
        $createdNames.Add($n1)

        $n2 = "${prefix}Block_AllIPv6_${tag}"
        New-NetFirewallRule -DisplayName $n2 `
            -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Program $exe -RemoteAddress '::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' | Out-Null
        $createdNames.Add($n2)

        $n3 = "${prefix}Block_LoopbackUDP_${tag}"
        New-NetFirewallRule -DisplayName $n3 `
            -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Program $exe -Protocol UDP -RemoteAddress '127.0.0.0/8' | Out-Null
        $createdNames.Add($n3)

        $n4 = "${prefix}Block_LoopbackOtherPorts_${tag}"
        New-NetFirewallRule -DisplayName $n4 `
            -Direction Outbound -Action Block -Enabled True -Profile Any `
            -Program $exe -Protocol TCP -RemoteAddress '127.0.0.0/8' -RemotePort $otherPorts | Out-Null
        $createdNames.Add($n4)
    }
} catch {
    foreach ($rn in $createdNames) {
        Get-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    }
    throw
}

if ($existingRules.Count -gt 0) {
    $existingRules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

Write-Output "[SBClaude] 已为槽位 $SlotId 的 $($exes.Count) 个程序原子施加补集防火墙死锁（仅放行 127.0.0.1:$AllowedPort）。"
exit 0
