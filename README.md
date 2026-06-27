# Bitwarden Passkey Provider for Windows

把 Bitwarden 保险库中的 passkey（FIDO2 credential）作为 Windows 第三方通行密钥
服务向系统提供。Windows 在 webauthn 流程里调用本 provider，本 provider 通过
Bitwarden CLI 拉取 vault，用 vault 中的 P-256 私钥完成断言签名。

## 系统要求

- Windows 11 24H2 build 26100.6725+ 或 25H2 26200.6725+（本机 25H2 26200.8655 已验证）
- Windows SDK 10.0.26100.0
- Visual Studio Build Tools 2022 + MSVC 14.4x
- 已安装 Bitwarden CLI（`bw.exe`，本机 2026.6.0 已验证）

## 目录结构

```
src/BitwardenPasskeyProvider/
  Package.appxmanifest          MSIX 清单
  BitwardenPasskeyProvider.vcxproj
  include/                      头文件
  src/                          实现
  third_party/json.hpp          nlohmann/json 单头依赖
tools/
  Install.cmd / Install.ps1     一键构建 + 部署 + 注册 + 同步
  Uninstall.cmd / Uninstall.ps1 一键卸载 + 清理日志
  build.cmd                     仅构建并组装到 dist/
  Deploy.ps1                    仅部署/注册（旧入口，Install 已覆盖）
  Enable-DevMode.ps1            开启开发者模式（需要管理员）
  Disable-DevMode.ps1           关闭开发者模式
  dump-webauthn-events.ps1      导出最近 WebAuthN 事件日志
  generate_placeholder_assets.py 生成占位 PNG
dist/BitwardenPasskeyProvider/  组装好的解包式 MSIX 目录
```

## 一键安装

```cmd
tools\Install.cmd
```

或直接调用 PowerShell：

```powershell
powershell -ExecutionPolicy Bypass -File tools\Install.ps1
```

可选参数：

- `-SkipBuild`：跳过 MSBuild，直接复用 `src\BitwardenPasskeyProvider\build\x64\Release\bin\BitwardenPasskeyProvider.exe`
- `-SkipDevMode`：不开启开发者模式
- `-NoSync`：仅注册不同步元数据
- `-MSBuildPath <path>`：手动指定 MSBuild.exe

安装会做完：构建 → 复制到 `dist/` → 必要时 elevate 开启开发者模式 → `Add-AppxPackage -Register` →
触发 `bwpasskeyprov:register` 与 `bwpasskeyprov:sync` → 打印当前状态、日志路径。

完成后：

1. 打开 `设置 → 账户 → 通行密钥 → 高级选项`，把 `Bitwarden Passkey Provider`
   切到开启。
2. 系统 Passkeys 列表中应能看到从 Bitwarden 同步过来的 passkey 候选。
3. 浏览器在支持 third-party passkey 的页面上会显示这些 passkey。

## 一键卸载

```cmd
tools\Uninstall.cmd
```

会卸载 Plugin、移除 AppX、清理 plugin 日志、可选关闭开发者模式（`-KeepDevMode` / `-KeepLogs` 控制）。

## 命令

```
BitwardenPasskeyProvider.exe register     注册插件到 Windows
BitwardenPasskeyProvider.exe unregister   卸载插件
BitwardenPasskeyProvider.exe status       查询注册/启用状态
BitwardenPasskeyProvider.exe bw-status    查询 Bitwarden CLI 状态
BitwardenPasskeyProvider.exe bw-list      解锁并打印 Bitwarden passkey 摘要
BitwardenPasskeyProvider.exe sync         拉取 Bitwarden passkey 并同步 metadata
BitwardenPasskeyProvider.exe unregister-clsid <CLSID>
                                          移除指定 CLSID 的旧 plugin 注册
```

也支持 protocol 激活：`bwpasskeyprov:register` / `bwpasskeyprov:unregister` /
`bwpasskeyprov:sync` / `bwpasskeyprov:bw-list` 等。带参数形式：
`bwpasskeyprov:unregister-clsid?<GUID>`。

## 凭据

provider 读取以下来源（按优先级）：

1. 环境变量 `BW_CLIENTID`、`BW_CLIENTSECRET`、`BW_PASSWORD`、`BW_SESSION`。
2. `%USERPROFILE%\.narrafork\secrets\bitwarden.json`：
   ```json
   {
     "apiKey": { "clientId": "user.xxx", "clientSecret": "xxx" },
     "masterPassword": "xxx"
   }
   ```

文件应仅当前用户可读；本仓库不应包含真实凭据。

## 安全说明

- `keyValue`、`clientSecret`、`masterPassword` 不会写入日志、命令行或网络。
- session 仅在调用 `bw` 子进程时通过环境变量传递，子进程结束后即从环境变量丢弃。
- Bitwarden CLI 把 FIDO2 `credentialId` 持久化为 UUID 字符串（如 `959c13b4-2429-4ebe-8d5c-e639b9beda38`），
  其原始字节就是 36 字符里的 16 字节 hex；本仓库的 `DecodeIdField` 自动识别 UUID 形式优先解
  HEX 字节，再回退 base64url。这一点和 webauthn 上的 `credentialId` 字节串一一对应；
  如果按 base64url 解，会得到 27 字节的垃圾数据。
- `keyValue` 是 base64url(PKCS#8 DER) ECDSA P-256 私钥（首字节 `0x30`）。
- `MakeCredential` 会在本地生成 P-256 私钥，并通过 Bitwarden CLI 把完整 fido2Credentials
  条目写回 vault；元数据通过 `WebAuthNPluginAuthenticatorAddCredentials` 增量同步给 Windows，
  不会覆盖已有缓存。

## 受限

- 用户验证目前依赖 Bitwarden CLI 的解锁状态；尚未集成 `WebAuthNPluginPerformUserVerification`
  触发 Windows Hello 二次确认。
- `MakeCredential` 已实现写回 Bitwarden（创建 login + fido2Credentials 条目）；
  signCount 通过 `bw edit item` 写回。受限于 Bitwarden CLI 同步窗口，多设备并发可能出现
  counter 短暂落后。
- 仅签发本机生成的 `none` 证明（fmt="none"），不附 attestationCert；如果 RP 强制要求 attestation
  会被拒绝。
