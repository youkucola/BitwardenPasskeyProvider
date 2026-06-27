#pragma once
//
// Plugin Registration Manager
//
// 封装 WebAuthNPluginGetAuthenticatorState / AddAuthenticator / RemoveAuthenticator /
// UpdateAuthenticatorDetails 等，以及把 Bitwarden passkey 元数据同步给 Windows。
//
#include <vector>
#include <string>
#include <cstdint>

#include "BitwardenPasskey.h"

namespace bwpk
{
    enum class PluginRegState
    {
        Unregistered = 0,
        Disabled,
        Enabled
    };

    class PluginRegistrationManager
    {
    public:
        static PluginRegistrationManager& Instance();

        // 查询当前注册/启用状态。失败返回 Unregistered。
        PluginRegState QueryState() const;

        // 注册插件到 Windows。成功后操作签名公钥写入注册表，供后续验签使用。
        // err 给出失败时的可读信息。
        bool Register(std::wstring* err = nullptr);

        // 卸载插件
        bool Unregister(std::wstring* err = nullptr);

        // 替换系统侧凭据元数据缓存
        bool SyncCredentials(const std::vector<BitwardenPasskey>& passkeys,
                             std::wstring* err = nullptr);

        // 仅追加（不清空），用于刚刚 MakeCredential 后把新 passkey 元数据
        // 加到系统缓存。
        bool AddCredentials(const std::vector<BitwardenPasskey>& passkeys,
                            std::wstring* err = nullptr);

        // 读取保存的 Windows 操作签名公钥。可能为空（早期注册前）。
        std::vector<uint8_t> LoadOpSignPubKey() const;

    private:
        PluginRegistrationManager() = default;
        bool SaveOpSignPubKey(const std::vector<uint8_t>& blob) const;

        std::vector<uint8_t> BuildAuthenticatorInfo() const;
    };
}
