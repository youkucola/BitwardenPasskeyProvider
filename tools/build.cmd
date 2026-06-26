@echo off
REM Bitwarden Passkey Provider 部署脚本（PowerShell 版见 build.ps1）。
REM 顺序：构建 → 部署目录拷贝 → AppX 注册。
setlocal
cd /d "%~dp0\.."
"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\amd64\MSBuild.exe" src\BitwardenPasskeyProvider\BitwardenPasskeyProvider.vcxproj -p:Configuration=Release -p:Platform=x64 -nologo
if errorlevel 1 exit /b 1
if not exist dist\BitwardenPasskeyProvider mkdir dist\BitwardenPasskeyProvider
copy /Y src\BitwardenPasskeyProvider\build\x64\Release\bin\BitwardenPasskeyProvider.exe dist\BitwardenPasskeyProvider\
copy /Y src\BitwardenPasskeyProvider\Package.appxmanifest dist\BitwardenPasskeyProvider\AppxManifest.xml
if not exist dist\BitwardenPasskeyProvider\Assets mkdir dist\BitwardenPasskeyProvider\Assets
xcopy /Y /E src\BitwardenPasskeyProvider\Assets\ dist\BitwardenPasskeyProvider\Assets\
echo Done. Now run powershell -ExecutionPolicy Bypass -File tools\Deploy.ps1
