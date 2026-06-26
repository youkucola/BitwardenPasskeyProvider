#pragma once
//
// Bitwarden 通行密钥的归一化结构
//
#include <string>
#include <vector>
#include <cstdint>

namespace bwpk
{
    // 归一化后的单个 Bitwarden FIDO2 凭据
    struct BitwardenPasskey
    {
        std::string  itemId;                // 登录项 id（用于回写 counter）
        std::wstring itemName;              // 登录项 name
        std::wstring rpId;                  // Relying Party ID
        std::wstring rpName;                // Relying Party Name
        std::wstring userName;              // 账号
        std::wstring userDisplayName;       // 账号展示名

        std::vector<uint8_t> credentialId;  // 解码后的 credential id（原 UUID hex bytes 或 base64url）
        std::string credentialIdRaw;        // 原始字符串（UUID 形式），用于回写
        std::vector<uint8_t> userHandle;    // 解码后的 user handle

        std::string keyAlgorithm;           // 例如 "ECDSA"
        std::string keyCurve;               // 例如 "P-256"
        std::string keyValueRaw;            // 原始 keyValue 字符串（未解码）
        uint32_t    counter = 0;
        bool        discoverable = true;
    };
}
