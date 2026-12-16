# SBClaude - 一键安全撤销系统改动（Windows）
# 仅撤销本工具写入的 SBClaude_* 防火墙规则与 SBClaudePanel 开机自启项，绝不删除任何本地槽位数据或归档目录！
param(
    [switch]$AlsoResetClaudeUri
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

# 1) 关闭开机自启项（仅限当前用户 Run 键中的 SBClaudePanel）
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Get-ItemProperty -Path $runKey -Name 'SBClaudePanel' -ErrorAction SilentlyContinue) {
    Remove-ItemProperty -Path $runKey -Name 'SBClaudePanel' -ErrorAction SilentlyContinue
    Write-Output '[OK] 已移除开机自启项 SBClaudePanel'
} else {
    Write-Output '[INFO] 未发现 SBClaudePanel 开机自启项'
}

# 2) 可选：如果 claude:// 当前指向 SBClaude 安全入口，清除该用户级覆盖
if ($AlsoResetClaudeUri) {
    $uriKey = 'HKCU:\Software\Classes\claude\shell\open\command'
    $cur = (Get-ItemProperty -Path $uriKey -Name '(default)' -ErrorAction SilentlyContinue).'(default)'
    if ($cur -and ($cur -like '*Launch-Desktop-Silent.vbs*' -or $cur -like '*--internal-slot_watchdog*')) {
        Set-ItemProperty -Path $uriKey -Name '(default)' -Value '' -ErrorAction SilentlyContinue
        Write-Output '[OK] 已清空由 SBClaude 写入的 claude:// 协议指向'
    }
}

# 3) 移除所有 SBClaude_* 防火墙规则（同时兼容清理历史遗留前缀；需管理员权限，绝不触碰任何其他规则）
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning '如需一并移除 Windows 防火墙中的 SBClaude_* 规则，请右键以管理员身份运行本脚本。'
    exit 0
}

$rules = @()
foreach ($pat in @('SBClaude_*', 'SBClaudeGuard_*', 'SBSBClaude_*')) {
    $rules += @(Get-NetFirewallRule -DisplayName $pat -ErrorAction SilentlyContinue)
}
if ($rules.Count -gt 0) {
    $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Write-Output "[OK] 已移除 $($rules.Count) 条 SBClaude_* 防火墙规则"
} else {
    Write-Output '[INFO] 未发现任何 SBClaude_* 防火墙规则'
}
Write-Output '[DONE] 系统改动已安全撤销（本地 slots\ 与 *-archive-* 备份目录均完整保留）。'
exit 0
