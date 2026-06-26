# 用 elevated PowerShell 注册解包式 MSIX。
# 1) 写入 HKLM AppModelUnlock\AllowDevelopmentWithoutDevLicense=1
# 2) Add-AppxPackage -Register <Path>\AppxManifest.xml -ForceUpdateFromAnyVersion
#
# 该脚本不会自动签名，也不会复制到其他位置；它只让当前用户能 sideload 调用本目录。
param(
    [Parameter(Mandatory = $true)] [string] $ManifestPath
)
$ErrorActionPreference = "Stop"

# 1. AppModelUnlock
$key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock"
if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
Set-ItemProperty -Path $key -Name AllowDevelopmentWithoutDevLicense -Value 1 -Type DWord

# 2. Register
Add-AppxPackage -Register $ManifestPath -ForceUpdateFromAnyVersion
Write-Host "Add-AppxPackage 完成。"
Get-AppxPackage -Name BitwardenPasskey.Provider | Format-List Name,PackageFullName,InstallLocation
