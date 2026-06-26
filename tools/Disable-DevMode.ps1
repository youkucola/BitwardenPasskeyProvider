# 关闭 Windows 开发者模式（AppModelUnlock = 0）。
$ErrorActionPreference = "Stop"
$key = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock"
if (Test-Path $key) {
    Set-ItemProperty -Path $key -Name AllowDevelopmentWithoutDevLicense -Value 0 -Type DWord
    $v = (Get-ItemProperty $key).AllowDevelopmentWithoutDevLicense
    Write-Host "AllowDevelopmentWithoutDevLicense = $v"
} else {
    Write-Host "key not present; nothing to disable"
}
