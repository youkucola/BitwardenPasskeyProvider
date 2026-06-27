#include "PasskeyProviderCom.h"

#include <windows.h>
#include <bcrypt.h>
#include <webauthn.h>
#include <webauthnplugin.h>

#include <chrono>
#include <cstring>
#include <mutex>
#include <vector>

#include "BitwardenCli.h"
#include "BitwardenPasskey.h"
#include "Cbor.h"
#include "Crypto.h"
#include "PluginConfig.h"
#include "PluginRegistrationManager.h"
#include "StringUtil.h"
#include "WebAuthnDynamic.h"
#include "third_party/json.hpp"

#pragma comment(lib, "bcrypt.lib")

namespace bwpk
{
    namespace
    {
        // 把诊断信息追加到 plugin 自己的日志文件，便于在系统调用 plugin 时排查
        void LogLine(const std::string& s)
        {
            wchar_t buf[MAX_PATH];
            DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
            if (n == 0 || n >= MAX_PATH) return;
            std::wstring p(buf, buf + n);
            p += L"\\BitwardenPasskeyProvider";
            CreateDirectoryW(p.c_str(), nullptr);
            p += L"\\plugin.log";
            FILE* f = nullptr;
            _wfopen_s(&f, p.c_str(), L"a");
            if (!f) return;
            SYSTEMTIME t; GetLocalTime(&t);
            char ts[32];
            std::snprintf(ts, sizeof(ts), "%04u-%02u-%02u %02u:%02u:%02u ",
                t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
            fwrite(ts, 1, std::strlen(ts), f);
            fwrite(s.data(), 1, s.size(), f);
            fputc('\n', f);
            fclose(f);
        }

        // 与 manager.exe 进程通信用：保险库的 master password / clientId / clientSecret 通过环境变量传入。
        // 仅在当前进程内存有效。
        std::string EnvUtf8(const wchar_t* name)
        {
            wchar_t buf[4096];
            DWORD n = GetEnvironmentVariableW(name, buf, _countof(buf));
            if (n == 0 || n >= _countof(buf)) return {};
            return str::Narrow(std::wstring(buf, buf + n));
        }

        // 计算 SHA-256
        std::vector<uint8_t> Sha256(const uint8_t* data, size_t len)
        {
            std::vector<uint8_t> hash(32);
            BCRYPT_ALG_HANDLE hAlg = nullptr;
            if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
                return {};
            BCRYPT_HASH_HANDLE hHash = nullptr;
            if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0)
            {
                BCryptHashData(hHash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0);
                BCryptFinishHash(hHash, hash.data(), static_cast<ULONG>(hash.size()), 0);
                BCryptDestroyHash(hHash);
            }
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return hash;
        }

        // 读完整文件内容到内存
        std::string ReadAllFile(const std::wstring& path)
        {
            HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h == INVALID_HANDLE_VALUE) return {};
            std::string s;
            char buf[4096];
            DWORD got = 0;
            while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0)
                s.append(buf, got);
            CloseHandle(h);
            return s;
        }

        // 如果环境变量缺失，从 %USERPROFILE%\.narrafork\secrets\bitwarden.json
        // 中按需把 BW_CLIENTID/BW_CLIENTSECRET/BW_PASSWORD 写入当前进程环境。
        // AppX 协议激活/Plugin COM 激活的进程不会继承父 shell 的环境，因此需要这里兜底。
        void TryLoadSecretsFile()
        {
            if (!EnvUtf8(L"BW_CLIENTID").empty()
                && !EnvUtf8(L"BW_CLIENTSECRET").empty()
                && !EnvUtf8(L"BW_PASSWORD").empty())
                return;

            wchar_t up[MAX_PATH];
            if (!GetEnvironmentVariableW(L"USERPROFILE", up, MAX_PATH)) return;
            std::wstring p = std::wstring(up) + L"\\.narrafork\\secrets\\bitwarden.json";

            std::string content = ReadAllFile(p);
            if (content.empty()) return;
            try
            {
                auto j = nlohmann::json::parse(content);
                if (EnvUtf8(L"BW_CLIENTID").empty() && j.contains("apiKey"))
                {
                    auto cid = j["apiKey"].value("clientId", "");
                    if (!cid.empty()) SetEnvironmentVariableW(L"BW_CLIENTID",
                        str::Widen(cid).c_str());
                }
                if (EnvUtf8(L"BW_CLIENTSECRET").empty() && j.contains("apiKey"))
                {
                    auto cs = j["apiKey"].value("clientSecret", "");
                    if (!cs.empty()) SetEnvironmentVariableW(L"BW_CLIENTSECRET",
                        str::Widen(cs).c_str());
                }
                if (EnvUtf8(L"BW_PASSWORD").empty())
                {
                    auto mp = j.value("masterPassword", "");
                    if (!mp.empty()) SetEnvironmentVariableW(L"BW_PASSWORD",
                        str::Widen(mp).c_str());
                }
            }
            catch (...) {}
        }

        // 拉取 Bitwarden 当前可用的 passkey。
        // 入参：通过环境变量提供 BW_CLIENTID/BW_CLIENTSECRET/BW_PASSWORD；如已解锁，从 BW_SESSION 复用。
        bool LoadBitwardenPasskeys(std::vector<BitwardenPasskey>& out, std::wstring* err)
        {
            // 如果父进程没传环境变量（COM/AppX 激活场景），从 secrets 文件兜底
            TryLoadSecretsFile();
            bw::CliClient cli;
            auto st = cli.Status();
            if (!st)
            {
                if (err) *err = L"无法获取 bw status";
                return false;
            }
            std::string session = EnvUtf8(L"BW_SESSION");
            if (st->status == bw::VaultStatus::Unauthenticated)
            {
                bw::LoginInput in{};
                in.clientId = EnvUtf8(L"BW_CLIENTID");
                in.clientSecret = EnvUtf8(L"BW_CLIENTSECRET");
                if (in.clientId.empty() || in.clientSecret.empty())
                {
                    if (err) *err = L"Bitwarden 未登录，且环境变量缺少 BW_CLIENTID/BW_CLIENTSECRET";
                    return false;
                }
                if (!cli.LoginWithApiKey(in, err)) return false;
                st = cli.Status();
            }
            if (st && st->status == bw::VaultStatus::Locked)
            {
                std::string pwd = EnvUtf8(L"BW_PASSWORD");
                if (pwd.empty())
                {
                    if (err) *err = L"保险库已锁定，需要环境变量 BW_PASSWORD 才能在 Provider 内解锁";
                    return false;
                }
                if (!cli.Unlock(pwd, session, err)) return false;
                SetEnvironmentVariableW(L"BW_SESSION", str::Widen(session).c_str());
            }
            if (session.empty())
            {
                if (err) *err = L"BW_SESSION 不可用";
                return false;
            }
            std::string js;
            if (!cli.ListItemsJson(session, js, err)) return false;
            out = bw::CliClient::ParsePasskeys(js, /*stripSecrets*/ false);
            return true;
        }

        // 找到第一个匹配 rpId + (allowList 为空或者命中) 的 passkey
        const BitwardenPasskey* PickPasskey(
            const std::vector<BitwardenPasskey>& list,
            const std::wstring& rpId,
            const std::vector<std::vector<uint8_t>>& allow)
        {
            for (const auto& p : list)
            {
                if (_wcsicmp(p.rpId.c_str(), rpId.c_str()) != 0) continue;
                if (allow.empty()) return &p;
                for (const auto& a : allow)
                {
                    if (a.size() == p.credentialId.size()
                        && std::memcmp(a.data(), p.credentialId.data(), a.size()) == 0)
                        return &p;
                }
            }
            return nullptr;
        }

        // 组装 GetAssertion 的 authenticatorData：rpIdHash(32) || flags(1) || signCount(4)
        std::vector<uint8_t> BuildAuthenticatorDataForAssertion(
            const std::string& rpIdUtf8, uint8_t flags, uint32_t signCount)
        {
            auto hash = Sha256(reinterpret_cast<const uint8_t*>(rpIdUtf8.data()), rpIdUtf8.size());
            std::vector<uint8_t> auth;
            auth.reserve(37);
            auth.insert(auth.end(), hash.begin(), hash.end());
            auth.push_back(flags);
            auth.push_back(static_cast<uint8_t>((signCount >> 24) & 0xFF));
            auth.push_back(static_cast<uint8_t>((signCount >> 16) & 0xFF));
            auth.push_back(static_cast<uint8_t>((signCount >> 8) & 0xFF));
            auth.push_back(static_cast<uint8_t>(signCount & 0xFF));
            return auth;
        }
        // 把 16 字节随机数格式化为 RFC 4122 UUID 字符串
        std::string FormatUuidLike(const uint8_t b[16])
        {
            char buf[37];
            std::snprintf(buf, sizeof(buf),
                "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                b[0],b[1],b[2],b[3], b[4],b[5], b[6],b[7],
                b[8],b[9], b[10],b[11],b[12],b[13],b[14],b[15]);
            return std::string(buf);
        }

        // base64url（无 padding）—— 用于 userHandle 等回写
        std::string Base64UrlNoPad(const uint8_t* data, size_t n)
        {
            static constexpr char kAlpha[] =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz"
                "0123456789-_";
            std::string out;
            out.reserve((n + 2) / 3 * 4);
            uint32_t buf = 0;
            int bits = 0;
            for (size_t i = 0; i < n; ++i)
            {
                buf = (buf << 8) | data[i];
                bits += 8;
                while (bits >= 6)
                {
                    bits -= 6;
                    out.push_back(kAlpha[(buf >> bits) & 0x3F]);
                }
            }
            if (bits > 0) out.push_back(kAlpha[(buf << (6 - bits)) & 0x3F]);
            return out;
        }
    } // namespace

    // -------- PasskeyProviderImpl --------
    PasskeyProviderImpl::PasskeyProviderImpl() = default;
    PasskeyProviderImpl::~PasskeyProviderImpl() = default;

    HRESULT PasskeyProviderImpl::QueryInterface(REFIID riid, void** ppv)
    {
        if (!ppv) return E_INVALIDARG;
        if (riid == IID_IUnknown || riid == dynapi::kIID_IPluginAuthenticator)
        {
            *ppv = static_cast<IPluginAuthenticator*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG PasskeyProviderImpl::AddRef() { return static_cast<ULONG>(++m_ref); }
    ULONG PasskeyProviderImpl::Release()
    {
        ULONG c = static_cast<ULONG>(--m_ref);
        if (c == 0) delete this;
        return c;
    }

    HRESULT PasskeyProviderImpl::MakeCredential(
        PCWEBAUTHN_PLUGIN_OPERATION_REQUEST req,
        PWEBAUTHN_PLUGIN_OPERATION_RESPONSE resp)
    {
        if (!req || !resp) return E_INVALIDARG;
        *resp = {};
        if (req->requestType != WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR)
            return E_NOTIMPL;

        const dynapi::Fns* fns = nullptr;
        if (!dynapi::EnsureLoaded(&fns))
        {
            LogLine("MakeCredential: webauthn.dll 动态绑定失败");
            return E_NOTIMPL;
        }

        // 1. 解码 MakeCredential 请求；两套导出按 GetAssertion 一样顺序尝试。
        EXPERIMENTAL_PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST decoded = nullptr;
        bool usedExperimental = true;
        HRESULT hr = E_NOTIMPL;
        if (fns->DecodeMakeCredential)
            hr = fns->DecodeMakeCredential(req->cbEncodedRequest, req->pbEncodedRequest, &decoded);
        if (FAILED(hr) || !decoded)
        {
            if (fns->DecodeMakeCredential_NonExp)
            {
                usedExperimental = false;
                hr = fns->DecodeMakeCredential_NonExp(req->cbEncodedRequest, req->pbEncodedRequest, &decoded);
            }
        }
        if (FAILED(hr) || !decoded)
        {
            LogLine("MakeCredential: Decode 失败 hr=0x" + std::to_string(static_cast<uint32_t>(hr)));
            return hr;
        }
        LogLine(std::string("MakeCredential: Decoded via ") + (usedExperimental ? "EXPERIMENTAL_" : "NonExperimental"));

        struct Cleanup
        {
            const dynapi::Fns* f;
            EXPERIMENTAL_PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST p;
            bool useExp;
            ~Cleanup()
            {
                if (p && f)
                {
                    if (useExp && f->FreeDecodedMakeCredential)
                        f->FreeDecodedMakeCredential(p);
                    else if (!useExp && f->FreeDecodedMakeCredential_NonExp)
                        f->FreeDecodedMakeCredential_NonExp(p);
                }
            }
        } cleanup{ fns, decoded, usedExperimental };

        // 检查支持的算法是否包含 ES256 (-7)
        bool es256 = false;
        for (DWORD i = 0; i < decoded->WebAuthNCredentialParameters.cCredentialParameters; ++i)
        {
            const auto& p = decoded->WebAuthNCredentialParameters.pCredentialParameters[i];
            if (p.lAlg == -7 && p.pwszCredentialType
                && wcscmp(p.pwszCredentialType, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY) == 0)
            {
                es256 = true; break;
            }
        }
        if (!es256)
        {
            LogLine("MakeCredential: RP 不接受 ES256");
            return NTE_NOT_SUPPORTED;
        }

        if (m_cancelled.load()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);

        // 2. 生成 P-256 密钥对
        std::vector<uint8_t> d, x, y;
        if (!pk::GenerateP256(d, x, y))
        {
            LogLine("MakeCredential: GenerateP256 失败");
            return NTE_BAD_KEY;
        }

        // 3. 生成 16 字节 credentialId（UUID 形态）
        uint8_t credBytes[16];
        if (BCryptGenRandom(nullptr, credBytes, sizeof(credBytes),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        {
            std::fill(d.begin(), d.end(), 0);
            return NTE_FAIL;
        }
        std::string credentialIdUuid = FormatUuidLike(credBytes);
        std::vector<uint8_t> credentialId(credBytes, credBytes + 16);

        // 4. 拉取 RP / User 信息
        std::wstring rpIdW   = decoded->pRpInformation && decoded->pRpInformation->pwszId
            ? decoded->pRpInformation->pwszId : L"";
        std::wstring rpNameW = decoded->pRpInformation && decoded->pRpInformation->pwszName
            ? decoded->pRpInformation->pwszName : rpIdW;
        std::wstring userNameW = L"user";
        std::wstring userDisplayW = userNameW;
        std::vector<uint8_t> userHandle;
        if (decoded->pUserInformation)
        {
            if (decoded->pUserInformation->pwszName)
                userNameW = decoded->pUserInformation->pwszName;
            if (decoded->pUserInformation->pwszDisplayName)
                userDisplayW = decoded->pUserInformation->pwszDisplayName;
            if (decoded->pUserInformation->cbId > 0 && decoded->pUserInformation->pbId)
                userHandle.assign(
                    decoded->pUserInformation->pbId,
                    decoded->pUserInformation->pbId + decoded->pUserInformation->cbId);
        }
        std::string rpIdUtf8;
        if (decoded->cbRpId > 0 && decoded->pbRpId)
            rpIdUtf8.assign(reinterpret_cast<const char*>(decoded->pbRpId),
                            reinterpret_cast<const char*>(decoded->pbRpId) + decoded->cbRpId);
        else
            rpIdUtf8 = str::Narrow(rpIdW);

        // 5. 构造 attested credential data
        // authData = rpIdHash(32) || flags(1) || signCount(4) || aaguid(16) || credIdLen(2BE) || credId(16) || COSE_Key
        const uint32_t signCount = 1;
        const uint8_t flags = 0x5D; // UP | UV | AT | BE | BS  (0x01|0x04|0x40|0x08|0x10)
        auto rpHash = Sha256(reinterpret_cast<const uint8_t*>(rpIdUtf8.data()), rpIdUtf8.size());
        auto cose = pk::BuildCoseEs256PublicKey(x, y);

        std::vector<uint8_t> authData;
        authData.reserve(37 + 16 + 2 + 16 + cose.size());
        authData.insert(authData.end(), rpHash.begin(), rpHash.end());
        authData.push_back(flags);
        authData.push_back(static_cast<uint8_t>((signCount >> 24) & 0xFF));
        authData.push_back(static_cast<uint8_t>((signCount >> 16) & 0xFF));
        authData.push_back(static_cast<uint8_t>((signCount >> 8) & 0xFF));
        authData.push_back(static_cast<uint8_t>(signCount & 0xFF));
        authData.insert(authData.end(),
            std::begin(kPluginAaguidBytes), std::end(kPluginAaguidBytes));
        authData.push_back(0x00); // credIdLen high byte
        authData.push_back(static_cast<uint8_t>(credentialId.size()));
        authData.insert(authData.end(), credentialId.begin(), credentialId.end());
        authData.insert(authData.end(), cose.begin(), cose.end());

        // 6. 构造 attestation = "none"，attStmt 为空 map
        cbor::Encoder att;
        att.MapHead(3);
        att.Text("fmt");      att.Text("none");
        att.Text("attStmt");  att.MapHead(0);
        att.Text("authData"); att.Bytes(authData);
        auto attObj = att.take();

        WEBAUTHN_CREDENTIAL_ATTESTATION attestation{};
        attestation.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_CURRENT_VERSION;
        attestation.pwszFormatType = L"none";
        attestation.cbAuthenticatorData = static_cast<DWORD>(authData.size());
        attestation.pbAuthenticatorData = authData.data();
        attestation.cbAttestation = 0;
        attestation.pbAttestation = nullptr;
        attestation.dwAttestationDecodeType = WEBAUTHN_ATTESTATION_DECODE_NONE;
        attestation.cbAttestationObject = static_cast<DWORD>(attObj.size());
        attestation.pbAttestationObject = attObj.data();
        attestation.cbCredentialId = static_cast<DWORD>(credentialId.size());
        attestation.pbCredentialId = credentialId.data();
        // V2+ 字段保持 0/null（value-initialization 已清零）。

        DWORD cb = 0;
        BYTE* pb = nullptr;
        HRESULT encHr = E_NOTIMPL;
        if (usedExperimental && fns->EncodeMakeCredential)
            encHr = fns->EncodeMakeCredential(&attestation, &cb, &pb);
        else if (!usedExperimental && fns->EncodeMakeCredential_NonExp)
            encHr = fns->EncodeMakeCredential_NonExp(&attestation, &cb, &pb);
        else if (fns->EncodeMakeCredential_NonExp)
            encHr = fns->EncodeMakeCredential_NonExp(&attestation, &cb, &pb);
        if (FAILED(encHr) || !pb)
        {
            std::fill(d.begin(), d.end(), 0);
            LogLine("MakeCredential: EncodeMakeCredential 失败 hr=0x" + std::to_string(static_cast<uint32_t>(encHr)));
            return encHr;
        }

        // 7. 把新 passkey 写入 Bitwarden
        std::string keyValueB64Url = pk::EncodeP256Pkcs8Base64Url(d, x, y);
        std::fill(d.begin(), d.end(), 0);
        if (keyValueB64Url.empty())
        {
            LogLine("MakeCredential: EncodeP256Pkcs8Base64Url 失败");
            return NTE_BAD_KEY;
        }
        std::string userHandleB64 = userHandle.empty()
            ? std::string{}
            : Base64UrlNoPad(userHandle.data(), userHandle.size());
        std::string sess = EnvUtf8(L"BW_SESSION");
        if (sess.empty())
        {
            // 触发一次 LoadBitwardenPasskeys 走解锁兜底
            std::vector<BitwardenPasskey> tmp;
            LoadBitwardenPasskeys(tmp, nullptr);
            sess = EnvUtf8(L"BW_SESSION");
        }
        std::string newItemId;
        bw::CliClient cli;
        std::wstring werr;
        if (!sess.empty())
        {
            bool ok = cli.CreatePasskeyItem(
                "Passkey - " + str::Narrow(rpNameW),
                rpIdUtf8,
                str::Narrow(rpNameW),
                userHandleB64,
                str::Narrow(userNameW),
                str::Narrow(userDisplayW),
                credentialIdUuid,
                keyValueB64Url,
                signCount,
                /*discoverable*/ true,
                sess,
                newItemId,
                &werr);
            LogLine(ok ? ("MakeCredential: Bitwarden 写入 ok id=" + newItemId)
                       : ("MakeCredential: Bitwarden 写入失败: " + str::Narrow(werr)));
            // 同步 metadata 到 Windows 缓存
            if (ok)
            {
                std::vector<BitwardenPasskey> ps;
                ps.reserve(1);
                BitwardenPasskey bp;
                bp.itemId = newItemId;
                bp.itemName = str::Widen("Passkey - " + str::Narrow(rpNameW));
                bp.rpId = rpIdW;
                bp.rpName = rpNameW;
                bp.userName = userNameW;
                bp.userDisplayName = userDisplayW;
                bp.credentialId = credentialId;
                bp.credentialIdRaw = credentialIdUuid;
                bp.userHandle = userHandle;
                bp.counter = signCount;
                ps.push_back(std::move(bp));
                PluginRegistrationManager::Instance().AddCredentials(ps, nullptr);
            }
        }
        else
        {
            LogLine("MakeCredential: 跳过 Bitwarden 写入（BW_SESSION 不可用）");
        }

        resp->cbEncodedResponse = cb;
        resp->pbEncodedResponse = pb;
        LogLine("MakeCredential: 成功 cb=" + std::to_string(cb));
        return S_OK;
    }

    HRESULT PasskeyProviderImpl::GetAssertion(
        PCWEBAUTHN_PLUGIN_OPERATION_REQUEST req,
        PWEBAUTHN_PLUGIN_OPERATION_RESPONSE resp)
    {
        if (!req || !resp) return E_INVALIDARG;
        *resp = {};
        if (req->requestType != WEBAUTHN_PLUGIN_REQUEST_TYPE_CTAP2_CBOR)
            return E_NOTIMPL;

        const dynapi::Fns* fns = nullptr;
        if (!dynapi::EnsureLoaded(&fns))
        {
            LogLine("GetAssertion: webauthn.dll 动态绑定失败");
            return E_NOTIMPL;
        }

        // 1. 解码 GetAssertion 请求 —— 两套导出（EXPERIMENTAL_/无前缀）实测在
        //    不同 Windows 子版本上可能其中一套返回 E_NOTIMPL。这里逐套尝试。
        EXPERIMENTAL_PWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST decoded = nullptr;
        bool usedExperimental = true;
        HRESULT hr = E_NOTIMPL;
        if (fns->DecodeGetAssertion)
            hr = fns->DecodeGetAssertion(req->cbEncodedRequest, req->pbEncodedRequest, &decoded);
        if (FAILED(hr) || !decoded)
        {
            if (fns->DecodeGetAssertion_NonExp)
            {
                usedExperimental = false;
                hr = fns->DecodeGetAssertion_NonExp(req->cbEncodedRequest, req->pbEncodedRequest, &decoded);
            }
        }
        if (FAILED(hr) || !decoded)
        {
            LogLine("GetAssertion: Decode 失败 hr=0x" + std::to_string(static_cast<uint32_t>(hr)));
            return hr;
        }
        LogLine(std::string("GetAssertion: Decoded via ") + (usedExperimental ? "EXPERIMENTAL_" : "NonExperimental"));

        struct Cleanup
        {
            const dynapi::Fns* f;
            EXPERIMENTAL_PWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST p;
            bool useExp;
            ~Cleanup()
            {
                if (p && f)
                {
                    if (useExp && f->FreeDecodedGetAssertion)
                        f->FreeDecodedGetAssertion(p);
                    else if (!useExp && f->FreeDecodedGetAssertion_NonExp)
                        f->FreeDecodedGetAssertion_NonExp(p);
                }
            }
        } cleanup{ fns, decoded, usedExperimental };

        std::wstring rpId = decoded->pwszRpId ? decoded->pwszRpId : L"";
        std::string  rpIdUtf8;
        if (decoded->cbRpId > 0 && decoded->pbRpId)
            rpIdUtf8.assign(reinterpret_cast<const char*>(decoded->pbRpId),
                            reinterpret_cast<const char*>(decoded->pbRpId) + decoded->cbRpId);
        else
            rpIdUtf8 = str::Narrow(rpId);

        // 提取 allowCredentials
        std::vector<std::vector<uint8_t>> allow;
        for (DWORD i = 0; i < decoded->CredentialList.cCredentials; ++i)
        {
            auto* c = decoded->CredentialList.ppCredentials[i];
            if (c && c->cbId > 0 && c->pbId)
                allow.emplace_back(c->pbId, c->pbId + c->cbId);
        }
        {
            std::string s = "GetAssertion: rpId=" + rpIdUtf8
                + " allowCount=" + std::to_string(allow.size());
            for (auto& a : allow) s += " allow=" + std::to_string(a.size()) + "B";
            LogLine(s);
        }

        // 2. 从 Bitwarden 拉取 passkey
        std::vector<BitwardenPasskey> all;
        std::wstring lerr;
        if (!LoadBitwardenPasskeys(all, &lerr))
        {
            LogLine("GetAssertion: 加载 Bitwarden 失败: " + str::Narrow(lerr));
            return NTE_NO_MEMORY;
        }
        {
            std::string s = "GetAssertion: bitwarden total=" + std::to_string(all.size());
            for (auto& p : all)
                if (_wcsicmp(p.rpId.c_str(), rpId.c_str()) == 0)
                    s += " match-rp cidLen=" + std::to_string(p.credentialId.size());
            LogLine(s);
        }

        const BitwardenPasskey* picked = PickPasskey(all, rpId, allow);
        if (!picked)
        {
            LogLine("GetAssertion: 未匹配到 passkey，返回 NTE_NOT_FOUND");
            return NTE_NOT_FOUND;
        }

        if (m_cancelled.load()) return HRESULT_FROM_WIN32(ERROR_CANCELLED);

        // 3. 解出 P-256 私钥
        std::vector<uint8_t> d, x, y;
        if (!pk::ParsePkcs8P256(picked->keyValueRaw, d, x, y))
        {
            LogLine("GetAssertion: ParsePkcs8P256 失败");
            return NTE_BAD_KEY;
        }

        // 4. 构造 authenticatorData：flags=UP(0x01)|UV(0x04)|BE(0x08)|BS(0x10)=0x1D
        const uint8_t flags = 0x1D;
        uint32_t signCount = picked->counter + 1;
        auto authData = BuildAuthenticatorDataForAssertion(rpIdUtf8, flags, signCount);

        // 5. 拼接 message = authData || clientDataHash 并签名
        std::vector<uint8_t> message;
        message.reserve(authData.size() + decoded->cbClientDataHash);
        message.insert(message.end(), authData.begin(), authData.end());
        if (decoded->cbClientDataHash > 0 && decoded->pbClientDataHash)
            message.insert(message.end(),
                decoded->pbClientDataHash,
                decoded->pbClientDataHash + decoded->cbClientDataHash);

        std::vector<uint8_t> signature;
        if (!pk::SignP256DerEcdsa(d, x, y, message.data(), message.size(), signature))
        {
            std::fill(d.begin(), d.end(), 0);
            LogLine("GetAssertion: SignP256DerEcdsa 失败");
            return NTE_BAD_SIGNATURE;
        }

        // 把私钥域立刻覆写
        std::fill(d.begin(), d.end(), 0);

        // 6. 构造 WEBAUTHN_ASSERTION 并编码响应
        WEBAUTHN_ASSERTION assertion{};
        assertion.dwVersion = WEBAUTHN_ASSERTION_CURRENT_VERSION;
        assertion.cbAuthenticatorData = static_cast<DWORD>(authData.size());
        assertion.pbAuthenticatorData = authData.data();
        assertion.cbSignature         = static_cast<DWORD>(signature.size());
        assertion.pbSignature         = signature.data();
        assertion.Credential.dwVersion = WEBAUTHN_CREDENTIAL_CURRENT_VERSION;
        assertion.Credential.cbId      = static_cast<DWORD>(picked->credentialId.size());
        assertion.Credential.pbId      = const_cast<PBYTE>(picked->credentialId.data());
        assertion.Credential.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
        assertion.cbUserId             = static_cast<DWORD>(picked->userHandle.size());
        assertion.pbUserId             = const_cast<PBYTE>(picked->userHandle.data());
        // V2+ 字段保持 0/null（结构体 value-initialization 已清零）。

        WEBAUTHN_USER_ENTITY_INFORMATION userInfo{};
        userInfo.dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION;
        userInfo.cbId = assertion.cbUserId;
        userInfo.pbId = assertion.pbUserId;
        std::wstring userName        = picked->userName.empty() ? L"user" : picked->userName;
        std::wstring userDisplayName = picked->userDisplayName.empty() ? userName : picked->userDisplayName;
        userInfo.pwszName        = userName.c_str();
        userInfo.pwszDisplayName = userDisplayName.c_str();

        EXPERIMENTAL_WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE response{};
        response.WebAuthNAssertion      = assertion;
        response.pUserInformation       = &userInfo;
        response.dwNumberOfCredentials  = 1;

        DWORD cb = 0;
        BYTE* pb = nullptr;
        HRESULT encHr = E_NOTIMPL;
        if (usedExperimental && fns->EncodeGetAssertion)
            encHr = fns->EncodeGetAssertion(&response, &cb, &pb);
        else if (!usedExperimental && fns->EncodeGetAssertion_NonExp)
            encHr = fns->EncodeGetAssertion_NonExp(&response, &cb, &pb);
        else if (fns->EncodeGetAssertion_NonExp)
            encHr = fns->EncodeGetAssertion_NonExp(&response, &cb, &pb);
        if (FAILED(encHr) || !pb)
        {
            LogLine("GetAssertion: EncodeGetAssertion 失败 hr=0x" + std::to_string(static_cast<uint32_t>(encHr)));
            return encHr;
        }
        resp->cbEncodedResponse = cb;
        resp->pbEncodedResponse = pb;
        LogLine("GetAssertion: 成功 cb=" + std::to_string(cb));

        // 把递增后的 counter 写回 Bitwarden，避免 RP 在二次登录时拒绝。
        // 失败仅记录日志，不影响本次 assertion 成功。
        if (!picked->itemId.empty() && !picked->credentialIdRaw.empty())
        {
            bw::CliClient cli;
            std::string sess = EnvUtf8(L"BW_SESSION");
            if (!sess.empty())
            {
                std::wstring werr;
                bool wbOk = cli.UpdateFido2Counter(picked->itemId,
                    picked->credentialIdRaw, signCount, sess, &werr);
                LogLine(wbOk ? ("counter writeback ok newCounter=" + std::to_string(signCount))
                             : ("counter writeback failed: " + str::Narrow(werr)));
            }
            else
            {
                LogLine("counter writeback skipped: BW_SESSION empty");
            }
        }
        return S_OK;
    }

    HRESULT PasskeyProviderImpl::CancelOperation(PCWEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST)
    {
        m_cancelled.store(true);
        return S_OK;
    }

    HRESULT PasskeyProviderImpl::GetLockStatus(PLUGIN_LOCK_STATUS* status)
    {
        if (!status) return E_INVALIDARG;
        // 当前实现里保险库锁定与否取决于 BW_SESSION 是否可用。
        auto session = EnvUtf8(L"BW_SESSION");
        *status = session.empty() ? PluginLocked : PluginUnlocked;
        return S_OK;
    }

    // -------- Factory --------
    HRESULT PasskeyProviderFactory::QueryInterface(REFIID riid, void** ppv)
    {
        if (!ppv) return E_INVALIDARG;
        if (riid == IID_IUnknown || riid == IID_IClassFactory)
        {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG PasskeyProviderFactory::AddRef() { return static_cast<ULONG>(++m_ref); }
    ULONG PasskeyProviderFactory::Release()
    {
        ULONG c = static_cast<ULONG>(--m_ref);
        if (c == 0) delete this;
        return c;
    }
    HRESULT PasskeyProviderFactory::CreateInstance(IUnknown* outer, REFIID riid, void** ppv)
    {
        if (!ppv) return E_INVALIDARG;
        *ppv = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        auto* impl = new (std::nothrow) PasskeyProviderImpl();
        if (!impl) return E_OUTOFMEMORY;
        HRESULT hr = impl->QueryInterface(riid, ppv);
        impl->Release();
        return hr;
    }
    HRESULT PasskeyProviderFactory::LockServer(BOOL) { return S_OK; }
}
