# Bitwarden Passkey Provider 一键安装脚本。
#
# 流程：
#   1. MSBuild Release|x64 构建。
#   2. 同步 EXE + manifest + Assets 到 dist\BitwardenPasskeyProvider\。
#   3. 必要时 elevate 开启开发者模式（AppModelUnlock）。
#   4. Remove + Register AppX。
#   5. 协议触发 register / sync。
#   6. 打印最终状态与启用指引。
#
# 参数：
#   -SkipBuild       仅打包/部署，不调 MSBuild。
#   -SkipDevMode     不写 AppModelUnlock；若系统未开启开发者模式将无法注册。
#   -NoSync          不在安装后做 Bitwarden -> Windows 元数据同步。
#   -MSBuildPath     指定 MSBuild.exe 完整路径。
[CmdletBinding()]
param(
    [switch] $SkipBuild,
    [switch] $SkipDevMode,
    [switch] $NoSync,
    [string] $MSBuildPath = ""
)

$ErrorActionPreference = "Stop"

function Write-Section($text) {
    Write-Host ""
    Write-Host "===> $text" -ForegroundColor Cyan
}

# ---- 路径 ----
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$srcDir   = Join-Path $repoRoot "src\BitwardenPasskeyProvider"
$vcxproj  = Join-Path $srcDir  "BitwardenPasskeyProvider.vcxproj"
$buildBin = Join-Path $srcDir  "build\x64\Release\bin\BitwardenPasskeyProvider.exe"
$distDir  = Join-Path $repoRoot "dist\BitwardenPasskeyProvider"
$manifestSrc = Join-Path $srcDir  "Package.appxmanifest"
$manifestDst = Join-Path $distDir "AppxManifest.xml"
$exeDst   = Join-Path $distDir "BitwardenPasskeyProvider.exe"
$assetsSrc = Join-Path $srcDir  "Assets"
$assetsDst = Join-Path $distDir "Assets"

# ---- 1. 构建 ----
if (-not $SkipBuild) {
    Write-Section "构建 Release|x64"
    if (-not $MSBuildPath) {
        $candidates = @(
            "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\amd64\MSBuild.exe",
            "C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\amd64\MSBuild.exe",
            "C:\Program Files\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe",
            "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\amd64\MSBuild.exe"
        )
        $MSBuildPath = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
        if (-not $MSBuildPath) {
            throw "未找到 MSBuild。请安装 Visual Studio 2022 Build Tools，或用 -MSBuildPath 指定。"
        }
    }
    Write-Host "MSBuild: $MSBuildPath"
    & $MSBuildPath $vcxproj `
        -p:Configuration=Release -p:Platform=x64 -nologo -m:1 | Write-Host
    if ($LASTEXITCODE -ne 0) { throw "MSBuild 失败 exitCode=$LASTEXITCODE" }
}

if (-not (Test-Path $buildBin)) {
    throw "未找到构建产物 $buildBin。"
}

# ---- 2. 组装 dist ----
Write-Section "同步 dist\BitwardenPasskeyProvider"
New-Item -ItemType Directory -Force -Path $distDir | Out-Null
# 如果 EXE 被旧 plugin 进程占用，先尝试停止
Get-Process -Name BitwardenPasskeyProvider -ErrorAction SilentlyContinue | Stop-Process -Force
Copy-Item -Path $buildBin    -Destination $exeDst      -Force
Copy-Item -Path $manifestSrc -Destination $manifestDst -Force
if (Test-Path $assetsSrc) {
    if (-not (Test-Path $assetsDst)) {
        New-Item -ItemType Directory -Force -Path $assetsDst | Out-Null
    }
    Copy-Item -Path (Join-Path $assetsSrc '*') -Destination $assetsDst -Recurse -Force
}

# ---- 3. 开发者模式 ----
$devModeKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock"
$devModeOn  = (Get-ItemProperty $devModeKey -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense -eq 1
if (-not $devModeOn -and -not $SkipDevMode) {
    Write-Section "开启开发者模式 (需要管理员)"
    $enable = Join-Path $PSScriptRoot "Enable-DevMode.ps1"
    Start-Process powershell -ArgumentList "-NoProfile","-ExecutionPolicy","Bypass","-File",$enable -Verb RunAs -Wait
    $devModeOn = (Get-ItemProperty $devModeKey -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense -eq 1
    if (-not $devModeOn) {
        throw "开发者模式仍未开启，无法 sideload AppX。"
    }
} elseif (-not $devModeOn) {
    Write-Host "已跳过开发者模式开启。如果当前系统未启用，Add-AppxPackage 将失败。" -ForegroundColor Yellow
}

# ---- 4. 注册 AppX ----
Write-Section "注册 AppX (Add-AppxPackage -Register)"
Get-AppxPackage -Name BitwardenPasskey.Provider -ErrorAction SilentlyContinue | Remove-AppxPackage -ErrorAction SilentlyContinue
Add-AppxPackage -Register $manifestDst -ForceUpdateFromAnyVersion
$pkg = Get-AppxPackage -Name BitwardenPasskey.Provider
Write-Host "已部署 $($pkg.PackageFullName)"

# ---- 5. 协议触发 register / sync ----
Write-Section "触发 plugin register"
Start-Process "bwpasskeyprov:register"
Start-Sleep -Seconds 3

if (-not $NoSync) {
    Write-Section "触发 plugin sync"
    Start-Process "bwpasskeyprov:sync"
    Start-Sleep -Seconds 10
}

# ---- 6. 汇报 ----
$logDir = "$env:LOCALAPPDATA\Packages\$($pkg.PackageFamilyName)\LocalCache\Local\BitwardenPasskeyProvider"
Write-Section "完成"
& $exeDst status 2>&1 | Write-Host
Write-Host ""
Write-Host "查看状态: $exeDst status"
Write-Host "协议入口: bwpasskeyprov:status / bwpasskeyprov:sync / bwpasskeyprov:register"
Write-Host "日志:    $logDir\register.log"
Write-Host "         $logDir\plugin.log"
Write-Host ""
Write-Host "下一步：打开 设置 > 账户 > 通行密钥 > 高级，启用 Bitwarden Passkey Provider。" -ForegroundColor Yellow
