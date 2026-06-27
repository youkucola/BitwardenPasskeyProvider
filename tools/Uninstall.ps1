# 一键卸载 Bitwarden Passkey Provider。
# 流程：
#   1. 通过协议触发 plugin unregister（让 webauthn.dll 移除 CLSID）。
#   2. Remove-AppxPackage 移除 AppX 注册。
#   3. 可选清理本地 plugin 日志目录与开发者模式开关。
[CmdletBinding()]
param(
    [switch] $KeepDevMode,
    [switch] $KeepLogs
)
$ErrorActionPreference = "Stop"

function Write-Section($text) {
    Write-Host ""
    Write-Host "===> $text" -ForegroundColor Cyan
}

# 1. 协议 unregister
Write-Section "触发 plugin unregister"
$pkg = Get-AppxPackage -Name BitwardenPasskey.Provider -ErrorAction SilentlyContinue
if ($pkg) {
    Start-Process "bwpasskeyprov:unregister"
    Start-Sleep -Seconds 3
}

# 2. 移除 AppX
Write-Section "移除 AppX"
if ($pkg) {
    Remove-AppxPackage -Package $pkg.PackageFullName
    Write-Host "已移除 $($pkg.PackageFullName)"
} else {
    Write-Host "AppX 未注册，跳过。"
}

# 3. 清理日志
if (-not $KeepLogs -and $pkg) {
    Write-Section "清理 plugin 日志"
    $logDir = "$env:LOCALAPPDATA\Packages\$($pkg.PackageFamilyName)\LocalCache\Local\BitwardenPasskeyProvider"
    if (Test-Path $logDir) {
        Remove-Item -Recurse -Force $logDir
        Write-Host "已删除 $logDir"
    }
}

# 4. 可选关闭开发者模式
if (-not $KeepDevMode) {
    Write-Section "可选：关闭开发者模式"
    $disable = Join-Path $PSScriptRoot "Disable-DevMode.ps1"
    if (Test-Path $disable) {
        Write-Host "运行 tools\Disable-DevMode.ps1 关闭开发者模式（需要管理员）..."
        Start-Process powershell -ArgumentList "-NoProfile","-ExecutionPolicy","Bypass","-File",$disable -Verb RunAs -Wait
    }
}

Write-Section "完成"
