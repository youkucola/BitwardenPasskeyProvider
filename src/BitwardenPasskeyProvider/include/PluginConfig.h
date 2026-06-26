#pragma once
//
// 通用配置项 / 全局常量
//
// 注意：使用前必须运行 tools/new-guid.ps1 生成新的 CLSID 和 AAGUID，
// 并同步替换本文件、Package.appxmanifest 中的 GUID。
//

#include <windows.h>

namespace bwpk
{
    // -------- 插件身份 --------
    // 本仓库提供的占位 GUID 仅供开发测试，请在分发前替换。
    // CLSID：COM 类标识；必须与 manifest 中 com:Class Id 一致。
    inline constexpr GUID kPluginClsid =
        // {0BC6E9F2-9F6D-4D62-9D86-7AD2D89A6E8F}
        { 0x0BC6E9F2, 0x9F6D, 0x4D62, { 0x9D, 0x86, 0x7A, 0xD2, 0xD8, 0x9A, 0x6E, 0x8F } };

    // AAGUID（FIDO Authenticator Attestation GUID），16 字节
    // {2B0F1A35-1F46-4BD2-B9C1-7D6A2C0F1A35}
    inline constexpr unsigned char kPluginAaguidBytes[16] = {
        0x2B, 0x0F, 0x1A, 0x35, 0x1F, 0x46, 0x4B, 0xD2,
        0xB9, 0xC1, 0x7D, 0x6A, 0x2C, 0x0F, 0x1A, 0x35
    };

    // AAGUID hex 字符串（去掉连字符，大写）—— 用于生成 CBOR authenticatorInfo
    inline constexpr wchar_t kPluginAaguidHexW[] = L"2B0F1A351F464BD2B9C17D6A2C0F1A35";

    // 插件展示名 / Plugin RP ID（用于嵌套 webauthn 调用时使用，可与产品域名一致）
    inline constexpr wchar_t kPluginName[] = L"Bitwarden Passkey Provider";
    inline constexpr wchar_t kPluginRpId[] = L"bitwarden-passkey-provider.local";

    // 注册表存储路径，用于保存 Windows 下发的操作签名公钥等元数据
    inline constexpr wchar_t kPluginRegistryPath[] = L"Software\\BitwardenPasskeyProvider";
    inline constexpr wchar_t kRegOpSignPubKey[]    = L"OpSignPubKey";

    // 启动参数：Windows 通过 COM 激活时携带
    inline constexpr wchar_t kPluginActivatedArg[] = L"-PluginActivated";
}
