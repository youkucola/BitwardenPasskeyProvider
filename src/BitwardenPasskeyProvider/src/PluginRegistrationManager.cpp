#include "PluginRegistrationManager.h"

#include <windows.h>
#include <webauthn.h>
#include <webauthnplugin.h>

#include <algorithm>
#include <cstring>
#include <memory>

#include "Cbor.h"
#include "PluginConfig.h"
#include "WebAuthnDynamic.h"

namespace bwpk
{
    namespace
    {
        // 用 RegOpenKeyEx 写入注册表
        bool WriteReg(const wchar_t* sub, const wchar_t* name,
                      const std::vector<uint8_t>& blob)
        {
            HKEY hk;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, nullptr, 0,
                KEY_WRITE, nullptr, &hk, nullptr) != ERROR_SUCCESS)
                return false;
            LONG r = RegSetValueExW(hk, name, 0, REG_BINARY,
                blob.data(), static_cast<DWORD>(blob.size()));
            RegCloseKey(hk);
            return r == ERROR_SUCCESS;
        }

        bool ReadReg(const wchar_t* sub, const wchar_t* name,
                     std::vector<uint8_t>& out)
        {
            HKEY hk;
            if (RegOpenKeyExW(HKEY_CURRENT_USER, sub, 0, KEY_READ, &hk) != ERROR_SUCCESS)
                return false;
            DWORD type = 0;
            DWORD cb = 0;
            LONG r = RegQueryValueExW(hk, name, nullptr, &type, nullptr, &cb);
            if (r != ERROR_SUCCESS || type != REG_BINARY || cb == 0)
            {
                RegCloseKey(hk);
                return false;
            }
            out.resize(cb);
            r = RegQueryValueExW(hk, name, nullptr, &type, out.data(), &cb);
            RegCloseKey(hk);
            return r == ERROR_SUCCESS;
        }
    }

    PluginRegistrationManager& PluginRegistrationManager::Instance()
    {
        static PluginRegistrationManager s;
        return s;
    }

    PluginRegState PluginRegistrationManager::QueryState() const
    {
        const dynapi::Fns* fns = nullptr;
        if (!dynapi::EnsureLoaded(&fns)) return PluginRegState::Unregistered;
        AUTHENTICATOR_STATE state{};
        HRESULT hr = fns->GetAuthenticatorState(kPluginClsid, &state);
        if (FAILED(hr)) return PluginRegState::Unregistered;
        return (state == AuthenticatorState_Enabled)
            ? PluginRegState::Enabled
            : PluginRegState::Disabled;
    }

    std::vector<uint8_t> PluginRegistrationManager::BuildAuthenticatorInfo() const
    {
        // CTAP CBOR authenticatorGetInfo 子集：
        //   1 versions = [FIDO_2_0, FIDO_2_1]
        //   2 extensions = [prf, hmac-secret]
        //   3 aaguid = 16 bytes
        //   4 options = { rk:true, up:true, uv:true }
        //   9 transports = [internal]
        //   10 algorithms = [{ alg:-7, type:"public-key" }]
        cbor::Encoder e;
        e.MapHead(6);
        e.Int(1);
        e.ArrayHead(2); e.Text("FIDO_2_0"); e.Text("FIDO_2_1");
        e.Int(2);
        e.ArrayHead(2); e.Text("prf"); e.Text("hmac-secret");
        e.Int(3);
        e.Bytes(kPluginAaguidBytes, sizeof(kPluginAaguidBytes));
        e.Int(4);
        e.MapHead(3);
        e.Text("rk"); e.Bool(true);
        e.Text("up"); e.Bool(true);
        e.Text("uv"); e.Bool(true);
        e.Int(9);
        e.ArrayHead(1); e.Text("internal");
        e.Int(10);
        e.ArrayHead(1);
        e.MapHead(2);
        e.Text("alg");  e.Int(-7);
        e.Text("type"); e.Text("public-key");
        return e.take();
    }

    bool PluginRegistrationManager::Register(std::wstring* err)
    {
        const dynapi::Fns* fns = nullptr;
        const char* missing = nullptr;
        if (!dynapi::EnsureLoaded(&fns, &missing))
        {
            if (err)
            {
                std::wstring w = L"webauthn.dll 不可用或缺少符号: ";
                if (missing)
                {
                    while (*missing) { w.push_back(static_cast<wchar_t>(*missing++)); }
                }
                *err = std::move(w);
            }
            return false;
        }

        auto info = BuildAuthenticatorInfo();
        WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS opt{
            .pwszAuthenticatorName = kPluginName,
            .rclsid               = kPluginClsid,
            .pwszPluginRpId       = kPluginRpId,
            .pwszLightThemeLogoSvg = nullptr,
            .pwszDarkThemeLogoSvg  = nullptr,
            .cbAuthenticatorInfo  = static_cast<DWORD>(info.size()),
            .pbAuthenticatorInfo  = info.data(),
            .cSupportedRpIds      = 0,
            .ppwszSupportedRpIds  = nullptr,
        };

        PWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE resp = nullptr;
        HRESULT hr = fns->AddAuthenticator(&opt, &resp);
        if (FAILED(hr))
        {
            if (err) *err = L"WebAuthNPluginAddAuthenticator 失败, HRESULT=0x"
                          + std::to_wstring(static_cast<uint32_t>(hr));
            return false;
        }
        if (resp && resp->cbOpSignPubKey > 0 && resp->pbOpSignPubKey)
        {
            std::vector<uint8_t> blob(resp->pbOpSignPubKey,
                resp->pbOpSignPubKey + resp->cbOpSignPubKey);
            SaveOpSignPubKey(blob);
        }
        fns->FreeAddResponse(resp);
        return true;
    }

    bool PluginRegistrationManager::Unregister(std::wstring* err)
    {
        const dynapi::Fns* fns = nullptr;
        if (!dynapi::EnsureLoaded(&fns))
        {
            if (err) *err = L"webauthn.dll 不可用";
            return false;
        }
        HRESULT hr = fns->RemoveAuthenticator(kPluginClsid);
        if (FAILED(hr))
        {
            if (err) *err = L"WebAuthNPluginRemoveAuthenticator 失败, HRESULT=0x"
                          + std::to_wstring(static_cast<uint32_t>(hr));
            return false;
        }
        return true;
    }

    bool PluginRegistrationManager::SyncCredentials(const std::vector<BitwardenPasskey>& passkeys,
                                                    std::wstring* err)
    {
        const dynapi::Fns* fns = nullptr;
        if (!dynapi::EnsureLoaded(&fns))
        {
            if (err) *err = L"webauthn.dll 不可用";
            return false;
        }

        // 先清空旧缓存，再批量写入
        HRESULT hrClear = fns->RemoveAllCredentials(kPluginClsid);
        if (FAILED(hrClear) && hrClear != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
        {
            if (err) *err = L"清除旧凭据元数据失败, HRESULT=0x"
                          + std::to_wstring(static_cast<uint32_t>(hrClear));
            return false;
        }

        if (passkeys.empty()) return true;

        // 需要保活 LPCWSTR 指针引用，用单独的 vector 存储字符串
        std::vector<std::wstring> rpIds, rpNames, userNames, userDisplays;
        rpIds.reserve(passkeys.size());
        rpNames.reserve(passkeys.size());
        userNames.reserve(passkeys.size());
        userDisplays.reserve(passkeys.size());

        std::vector<WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS> details;
        details.reserve(passkeys.size());

        for (const auto& p : passkeys)
        {
            if (p.credentialId.empty() || p.userHandle.empty()
                || p.rpId.empty() || p.userName.empty())
                continue;
            rpIds.push_back(p.rpId);
            rpNames.push_back(p.rpName.empty() ? p.rpId : p.rpName);
            userNames.push_back(p.userName);
            userDisplays.push_back(p.userDisplayName.empty()
                ? p.userName : p.userDisplayName);

            WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS d{};
            d.cbCredentialId = static_cast<DWORD>(p.credentialId.size());
            d.pbCredentialId = p.credentialId.data();
            d.pwszRpId       = rpIds.back().c_str();
            d.pwszRpName     = rpNames.back().c_str();
            d.cbUserId       = static_cast<DWORD>(p.userHandle.size());
            d.pbUserId       = p.userHandle.data();
            d.pwszUserName        = userNames.back().c_str();
            d.pwszUserDisplayName = userDisplays.back().c_str();
            details.push_back(d);
        }
        if (details.empty()) return true;

        HRESULT hr = fns->AddCredentials(
            kPluginClsid,
            static_cast<DWORD>(details.size()),
            details.data());
        if (FAILED(hr))
        {
            if (err) *err = L"添加凭据元数据失败, HRESULT=0x"
                          + std::to_wstring(static_cast<uint32_t>(hr));
            return false;
        }
        return true;
    }

    bool PluginRegistrationManager::AddCredentials(const std::vector<BitwardenPasskey>& passkeys,
                                                   std::wstring* err)
    {
        const dynapi::Fns* fns = nullptr;
        if (!dynapi::EnsureLoaded(&fns))
        {
            if (err) *err = L"webauthn.dll 不可用";
            return false;
        }
        if (passkeys.empty()) return true;

        std::vector<std::wstring> rpIds, rpNames, userNames, userDisplays;
        rpIds.reserve(passkeys.size());
        rpNames.reserve(passkeys.size());
        userNames.reserve(passkeys.size());
        userDisplays.reserve(passkeys.size());

        std::vector<WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS> details;
        details.reserve(passkeys.size());

        for (const auto& p : passkeys)
        {
            if (p.credentialId.empty() || p.userHandle.empty()
                || p.rpId.empty() || p.userName.empty())
                continue;
            rpIds.push_back(p.rpId);
            rpNames.push_back(p.rpName.empty() ? p.rpId : p.rpName);
            userNames.push_back(p.userName);
            userDisplays.push_back(p.userDisplayName.empty()
                ? p.userName : p.userDisplayName);

            WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS d{};
            d.cbCredentialId = static_cast<DWORD>(p.credentialId.size());
            d.pbCredentialId = p.credentialId.data();
            d.pwszRpId       = rpIds.back().c_str();
            d.pwszRpName     = rpNames.back().c_str();
            d.cbUserId       = static_cast<DWORD>(p.userHandle.size());
            d.pbUserId       = p.userHandle.data();
            d.pwszUserName        = userNames.back().c_str();
            d.pwszUserDisplayName = userDisplays.back().c_str();
            details.push_back(d);
        }
        if (details.empty()) return true;

        HRESULT hr = fns->AddCredentials(
            kPluginClsid,
            static_cast<DWORD>(details.size()),
            details.data());
        if (FAILED(hr))
        {
            if (err) *err = L"AddCredentials 失败, HRESULT=0x"
                          + std::to_wstring(static_cast<uint32_t>(hr));
            return false;
        }
        return true;
    }

    bool PluginRegistrationManager::SaveOpSignPubKey(const std::vector<uint8_t>& blob) const
    {
        return WriteReg(kPluginRegistryPath, kRegOpSignPubKey, blob);
    }

    std::vector<uint8_t> PluginRegistrationManager::LoadOpSignPubKey() const
    {
        std::vector<uint8_t> b;
        ReadReg(kPluginRegistryPath, kRegOpSignPubKey, b);
        return b;
    }
}
