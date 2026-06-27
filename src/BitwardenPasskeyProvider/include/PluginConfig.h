#pragma once
//
// 通用配置项 / 全局常量
//
// CLSID  : 628404BE-8822-4977-82A7-83374455CB12
// AAGUID : 9891BC28-5AFB-4597-8060-7B2CF02A22B6
// 二者通过 tools/new-guid 风格命令生成；修改时必须同步 Package.appxmanifest
// 与 dist/BitwardenPasskeyProvider/AppxManifest.xml。
//

#include <windows.h>

namespace bwpk
{
    // -------- 插件身份 --------
    // CLSID：COM 类标识；必须与 manifest 中 com:Class Id 一致。
    inline constexpr GUID kPluginClsid =
        // {628404BE-8822-4977-82A7-83374455CB12}
        { 0x628404BE, 0x8822, 0x4977, { 0x82, 0xA7, 0x83, 0x37, 0x44, 0x55, 0xCB, 0x12 } };

    // AAGUID（FIDO Authenticator Attestation GUID），16 字节大端表示。
    // {9891BC28-5AFB-4597-8060-7B2CF02A22B6}
    inline constexpr unsigned char kPluginAaguidBytes[16] = {
        0x98, 0x91, 0xBC, 0x28, 0x5A, 0xFB, 0x45, 0x97,
        0x80, 0x60, 0x7B, 0x2C, 0xF0, 0x2A, 0x22, 0xB6
    };

    // AAGUID hex 字符串（去掉连字符，大写）—— 用于生成 CBOR authenticatorInfo
    inline constexpr wchar_t kPluginAaguidHexW[] = L"9891BC285AFB459780607B2CF02A22B6";

    // 插件展示名 / Plugin RP ID（用于嵌套 webauthn 调用时使用，可与产品域名一致）
    inline constexpr wchar_t kPluginName[] = L"Bitwarden Passkey Provider";
    inline constexpr wchar_t kPluginRpId[] = L"bitwarden-passkey-provider.local";

    // 注册表存储路径，用于保存 Windows 下发的操作签名公钥等元数据
    inline constexpr wchar_t kPluginRegistryPath[] = L"Software\\BitwardenPasskeyProvider";
    inline constexpr wchar_t kRegOpSignPubKey[]    = L"OpSignPubKey";

    // 启动参数：Windows 通过 COM 激活时携带
    inline constexpr wchar_t kPluginActivatedArg[] = L"-PluginActivated";
}
