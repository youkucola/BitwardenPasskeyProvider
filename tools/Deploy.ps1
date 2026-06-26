# 部署 Bitwarden Passkey Provider。
# 流程：
#   1. 必须先用 tools\build.cmd 或 MSBuild 完成构建并组装到 dist\BitwardenPasskeyProvider\。
#   2. 本脚本检查/开启开发者模式，注册 AppX，然后通过 protocol 调用 register / sync。
#
# 注意：开启开发者模式需要管理员；脚本会自动 elevate。完成后可调用
#   tools\Disable-DevMode.ps1
# 关闭开发者模式（但仍保留 AppX 注册）。
[CmdletBinding()]
param(
    [switch] $SkipDevMode,
    [switch] $SyncNow
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot ".."))
$distDir = Join-Path $root "dist\BitwardenPasskeyProvider"
$manifest = Join-Path $distDir "AppxManifest.xml"
if (-not (Test-Path $manifest)) {
    throw "未找到 $manifest；请先运行 build.cmd / MSBuild。"
}

if (-not $SkipDevMode) {
    $key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock"
    $cur = (Get-ItemProperty $key -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
    if ($cur -ne 1) {
        Write-Host "需要开启开发者模式（请在 UAC 弹窗中同意）"
        $enable = Join-Path $PSScriptRoot "Enable-DevMode.ps1"
        Start-Process powershell -ArgumentList "-NoProfile","-ExecutionPolicy","Bypass","-File",$enable -Verb RunAs -Wait
    }
}

Write-Host "注册 AppX 包..."
Get-AppxPackage -Name BitwardenPasskey.Provider -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue
Add-AppxPackage -Register $manifest -ForceUpdateFromAnyVersion

$pkg = Get-AppxPackage -Name BitwardenPasskey.Provider
Write-Host "已部署：$($pkg.PackageFullName)"
Write-Host "InstallLocation: $($pkg.InstallLocation)"

Write-Host "通过协议触发 register（写入 Windows 插件注册表）..."
Start-Process "bwpasskeyprov:register"
Start-Sleep -Seconds 3

if ($SyncNow) {
    Write-Host "通过协议触发 sync..."
    Start-Process "bwpasskeyprov:sync"
    Start-Sleep -Seconds 8
}

Write-Host "完成。"
Write-Host "查询状态: powershell -NoProfile -Command `"& '$($pkg.InstallLocation)\BitwardenPasskeyProvider.exe' status`""
Write-Host "或：Start-Process 'bwpasskeyprov:status'"
Write-Host "日志：$env:LOCALAPPDATA\Packages\$($pkg.PackageFamilyName)\LocalCache\Local\BitwardenPasskeyProvider\register.log"
