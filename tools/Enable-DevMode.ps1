# 临时开启 Windows 开发者模式（AppModelUnlock）。
# 仅设置 AllowDevelopmentWithoutDevLicense=1；不开启 portable device 选项。
# 完成 sideload 后可以再用 Disable-DevMode.ps1 关闭。
$ErrorActionPreference = "Stop"
$key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock"
if (-not (Test-Path $key)) {
    New-Item -Path $key -Force | Out-Null
}
Set-ItemProperty -Path $key -Name AllowDevelopmentWithoutDevLicense -Value 1 -Type DWord
$v = (Get-ItemProperty $key).AllowDevelopmentWithoutDevLicense
Write-Host "AllowDevelopmentWithoutDevLicense = $v"
