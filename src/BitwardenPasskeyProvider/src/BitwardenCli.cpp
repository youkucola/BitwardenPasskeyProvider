#include "BitwardenCli.h"

#include <windows.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <sstream>

#include "Base64.h"
#include "StringUtil.h"
#include "third_party/json.hpp"

namespace bwpk::bw
{
    namespace
    {
        using json = nlohmann::json;

        // 把字符串包装为 "argv 风格" 命令行字符串（CreateProcessW 需要单一 lpCommandLine）。
        // 简单实现：每个参数用双引号包裹，对内部的 " 与 \ 进行最小转义。
        std::wstring QuoteArg(const std::wstring& a)
        {
            if (!a.empty() && a.find_first_of(L" \t\"\\") == std::wstring::npos)
                return a;
            std::wstring out;
            out.push_back(L'"');
            for (size_t i = 0; i < a.size(); ++i)
            {
                size_t backslashes = 0;
                while (i < a.size() && a[i] == L'\\')
                {
                    ++backslashes;
                    ++i;
                }
                if (i == a.size())
                {
                    out.append(backslashes * 2, L'\\');
                    break;
                }
                if (a[i] == L'"')
                {
                    out.append(backslashes * 2 + 1, L'\\');
                    out.push_back(L'"');
                }
                else
                {
                    out.append(backslashes, L'\\');
                    out.push_back(a[i]);
                }
            }
            out.push_back(L'"');
            return out;
        }

        std::wstring JoinCommand(const std::wstring& exe, const std::vector<std::wstring>& args)
        {
            std::wstring cmd = QuoteArg(exe);
            for (auto& a : args)
            {
                cmd.push_back(L' ');
                cmd.append(QuoteArg(a));
            }
            return cmd;
        }

        std::wstring BuildEnvironmentBlock(const std::vector<std::wstring>& extra)
        {
            // 复制当前进程环境，再追加 extra。环境块以 \0 分隔，以 \0\0 结尾。
            LPWCH oldEnv = GetEnvironmentStringsW();
            std::wstring block;
            for (LPWCH p = oldEnv; *p; )
            {
                size_t len = wcslen(p);
                block.append(p, len);
                block.push_back(L'\0');
                p += len + 1;
            }
            FreeEnvironmentStringsW(oldEnv);

            for (const auto& e : extra)
            {
                block.append(e);
                block.push_back(L'\0');
            }
            block.push_back(L'\0');
            return block;
        }

        std::string TrimWs(const std::string& s)
        {
            size_t a = 0, b = s.size();
            while (a < b && (s[a] == ' ' || s[a] == '\r' || s[a] == '\n' || s[a] == '\t')) ++a;
            while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\r' || s[b - 1] == '\n' || s[b - 1] == '\t')) --b;
            return s.substr(a, b - a);
        }

        bool DecodeB64Opt(const json& j, const char* key, std::vector<uint8_t>& out)
        {
            auto it = j.find(key);
            if (it == j.end() || it->is_null()) return false;
            if (!it->is_string()) return false;
            return base64::DecodeAny(it->get<std::string>(), out);
        }

        // Bitwarden 把某些字段（credentialId、userHandle 偶有）写成 UUID 字符串
        // 形如 "959c13b4-2429-4ebe-8d5c-e639b9beda38"。WebAuthn 上的真实 credentialId
        // 就是这 16 字节字节串，必须按字面 hex 解出而不是 base64url。
        bool LooksLikeUuid(const std::string& v)
        {
            if (v.size() != 36) return false;
            for (size_t i = 0; i < 36; ++i)
            {
                char c = v[i];
                if (i == 8 || i == 13 || i == 18 || i == 23)
                {
                    if (c != '-') return false;
                }
                else
                {
                    bool ok = (c >= '0' && c <= '9') ||
                              (c >= 'a' && c <= 'f') ||
                              (c >= 'A' && c <= 'F');
                    if (!ok) return false;
                }
            }
            return true;
        }

        uint8_t HexNibble(char c)
        {
            if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
            if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
            return static_cast<uint8_t>(c - 'A' + 10);
        }

        std::vector<uint8_t> UuidStringToBytes(const std::string& v)
        {
            std::vector<uint8_t> out;
            out.reserve(16);
            for (size_t i = 0; i < v.size(); ++i)
            {
                if (v[i] == '-') continue;
                uint8_t hi = HexNibble(v[i]);
                uint8_t lo = HexNibble(v[++i]);
                out.push_back(static_cast<uint8_t>((hi << 4) | lo));
            }
            return out;
        }

        // 解码 credentialId / userHandle：优先 UUID，再回退 base64url
        bool DecodeIdField(const json& j, const char* key, std::vector<uint8_t>& out)
        {
            auto it = j.find(key);
            if (it == j.end() || it->is_null() || !it->is_string()) return false;
            const auto& s = it->get_ref<const std::string&>();
            if (LooksLikeUuid(s))
            {
                out = UuidStringToBytes(s);
                return out.size() == 16;
            }
            return base64::DecodeAny(s, out);
        }

        std::wstring WideOpt(const json& j, const char* key)
        {
            auto it = j.find(key);
            if (it == j.end() || it->is_null() || !it->is_string()) return {};
            return str::Widen(it->get<std::string>());
        }

        std::string NarrowOpt(const json& j, const char* key)
        {
            auto it = j.find(key);
            if (it == j.end() || it->is_null() || !it->is_string()) return {};
            return it->get<std::string>();
        }
    }

    CliClient::CliClient(std::wstring bwExePath)
        : m_bwExe(std::move(bwExePath))
    {
        if (m_bwExe.empty()) m_bwExe = L"bw.exe";
    }

    bool CliClient::RunBw(const std::vector<std::wstring>& args,
                          const std::vector<std::wstring>& extraEnv,
                          std::string& stdoutBuf,
                          std::wstring* errOut,
                          DWORD* exitCodeOut)
    {
        stdoutBuf.clear();

        HANDLE hStdOutRead = nullptr, hStdOutWrite = nullptr;
        SECURITY_ATTRIBUTES sa{ sizeof(sa), nullptr, TRUE };
        if (!CreatePipe(&hStdOutRead, &hStdOutWrite, &sa, 0))
        {
            if (errOut) *errOut = L"CreatePipe stdout 失败";
            return false;
        }
        SetHandleInformation(hStdOutRead, HANDLE_FLAG_INHERIT, 0);

        // stderr 用同一根 pipe 收，避免子进程卡住；但本实现里只读 stdout，
        // 因此 stderr 也指向 stdout。
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = hStdOutWrite;
        si.hStdError = hStdOutWrite;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

        PROCESS_INFORMATION pi{};

        std::wstring cmd = JoinCommand(m_bwExe, args);
        std::vector<wchar_t> cmdMut(cmd.begin(), cmd.end());
        cmdMut.push_back(L'\0');

        std::wstring envBlock = BuildEnvironmentBlock(extraEnv);

        DWORD flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
        BOOL ok = CreateProcessW(
            nullptr,
            cmdMut.data(),
            nullptr, nullptr,
            TRUE,
            flags,
            envBlock.data(),
            nullptr,
            &si,
            &pi);

        CloseHandle(hStdOutWrite);

        if (!ok)
        {
            CloseHandle(hStdOutRead);
            if (errOut) *errOut = L"启动 bw 进程失败 (CreateProcess)";
            return false;
        }

        // 读到 EOF
        constexpr DWORD kBuf = 8192;
        std::vector<char> buf(kBuf);
        for (;;)
        {
            DWORD got = 0;
            BOOL r = ReadFile(hStdOutRead, buf.data(), kBuf, &got, nullptr);
            if (!r || got == 0) break;
            stdoutBuf.append(buf.data(), got);
        }
        CloseHandle(hStdOutRead);

        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD exitCode = 0;
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        if (exitCodeOut) *exitCodeOut = exitCode;
        if (exitCode != 0)
        {
            if (errOut)
            {
                std::wstring e = L"bw 退出码非 0: ";
                e += std::to_wstring(exitCode);
                if (!stdoutBuf.empty())
                {
                    e += L"; 输出片段: ";
                    e += str::Widen(stdoutBuf.substr(0, std::min<size_t>(stdoutBuf.size(), 400)));
                }
                *errOut = std::move(e);
            }
            return false;
        }
        return true;
    }

    std::optional<StatusInfo> CliClient::Status()
    {
        std::string out;
        // bw status 输出 json 对象（包含可能的 "object":"template" 包装，旧版本无）
        if (!RunBw({ L"status" }, {}, out, nullptr)) return std::nullopt;
        try
        {
            auto j = json::parse(TrimWs(out));
            // 部分版本会用 {"object":"template","template":{...}} 包装
            if (j.contains("template") && j["template"].is_object())
                j = j["template"];

            StatusInfo info;
            std::string s = j.value("status", "");
            if (s == "unauthenticated") info.status = VaultStatus::Unauthenticated;
            else if (s == "locked")     info.status = VaultStatus::Locked;
            else if (s == "unlocked")   info.status = VaultStatus::Unlocked;
            else                        info.status = VaultStatus::Unknown;
            info.userEmail = WideOpt(j, "userEmail");
            info.serverUrl = WideOpt(j, "serverUrl");
            return info;
        }
        catch (...) { return std::nullopt; }
    }

    bool CliClient::LoginWithApiKey(const LoginInput& input, std::wstring* error)
    {
        if (auto st = Status())
        {
            if (st->status != VaultStatus::Unauthenticated)
                return true; // 已登录
        }

        std::vector<std::wstring> env;
        env.push_back(L"BW_CLIENTID=" + str::Widen(input.clientId));
        env.push_back(L"BW_CLIENTSECRET=" + str::Widen(input.clientSecret));

        std::string out;
        return RunBw({ L"login", L"--apikey", L"--nointeraction" },
            env, out, error);
    }

    bool CliClient::Unlock(const std::string& masterPassword,
                           std::string& sessionOut,
                           std::wstring* error)
    {
        std::vector<std::wstring> env;
        env.push_back(L"BW_PASSWORD=" + str::Widen(masterPassword));
        std::string out;
        if (!RunBw({ L"unlock", L"--passwordenv", L"BW_PASSWORD",
                     L"--raw", L"--nointeraction" }, env, out, error))
            return false;
        sessionOut = TrimWs(out);
        return !sessionOut.empty();
    }

    bool CliClient::Sync(const std::string& session, std::wstring* error)
    {
        std::vector<std::wstring> env;
        env.push_back(L"BW_SESSION=" + str::Widen(session));
        std::string out;
        return RunBw({ L"sync", L"--nointeraction" }, env, out, error);
    }

    bool CliClient::ListItemsJson(const std::string& session,
                                  std::string& jsonOut,
                                  std::wstring* error)
    {
        std::vector<std::wstring> env;
        env.push_back(L"BW_SESSION=" + str::Widen(session));
        return RunBw({ L"list", L"items", L"--nointeraction" },
            env, jsonOut, error);
    }

    bool CliClient::GetItemJson(const std::string& itemId,
                                const std::string& session,
                                std::string& jsonOut,
                                std::wstring* error)
    {
        std::vector<std::wstring> env;
        env.push_back(L"BW_SESSION=" + str::Widen(session));
        return RunBw({ L"get", L"item", str::Widen(itemId), L"--nointeraction" },
            env, jsonOut, error);
    }

    bool CliClient::EditItem(const std::string& itemId,
                             const std::string& encodedJson,
                             const std::string& session,
                             std::wstring* error)
    {
        std::vector<std::wstring> env;
        env.push_back(L"BW_SESSION=" + str::Widen(session));
        std::string out;
        return RunBw({ L"edit", L"item", str::Widen(itemId),
                       str::Widen(encodedJson), L"--nointeraction" },
            env, out, error);
    }

    bool CliClient::CreateItem(const std::string& encodedJson,
                               const std::string& session,
                               std::string& newItemIdOut,
                               std::wstring* error)
    {
        std::vector<std::wstring> env;
        env.push_back(L"BW_SESSION=" + str::Widen(session));
        std::string out;
        if (!RunBw({ L"create", L"item", str::Widen(encodedJson),
                     L"--nointeraction" }, env, out, error))
            return false;
        try
        {
            auto j = json::parse(out);
            newItemIdOut = j.value("id", "");
            return !newItemIdOut.empty();
        }
        catch (...)
        {
            if (error) *error = L"bw create item 返回非 JSON";
            return false;
        }
    }

    namespace
    {
        std::string Base64Encode(const std::string& bytes)
        {
            static constexpr char kAlpha[] =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz"
                "0123456789+/";
            std::string out;
            out.reserve((bytes.size() + 2) / 3 * 4);
            uint32_t buf = 0;
            int bits = 0;
            for (unsigned char c : bytes)
            {
                buf = (buf << 8) | c;
                bits += 8;
                while (bits >= 6)
                {
                    bits -= 6;
                    out.push_back(kAlpha[(buf >> bits) & 0x3F]);
                }
            }
            if (bits > 0) out.push_back(kAlpha[(buf << (6 - bits)) & 0x3F]);
            while (out.size() % 4) out.push_back('=');
            return out;
        }
    }

    bool CliClient::UpdateFido2Counter(const std::string& itemId,
                                       const std::string& credentialIdUuid,
                                       uint32_t newCounter,
                                       const std::string& session,
                                       std::wstring* error)
    {
        std::string itemJson;
        if (!GetItemJson(itemId, session, itemJson, error)) return false;
        json j;
        try { j = json::parse(itemJson); }
        catch (...) {
            if (error) *error = L"bw get item 返回非 JSON";
            return false;
        }
        auto loginIt = j.find("login");
        if (loginIt == j.end() || !loginIt->is_object())
        {
            if (error) *error = L"item 不含 login";
            return false;
        }
        auto credsIt = loginIt->find("fido2Credentials");
        if (credsIt == loginIt->end() || !credsIt->is_array())
        {
            if (error) *error = L"item 不含 fido2Credentials";
            return false;
        }
        bool found = false;
        for (auto& c : *credsIt)
        {
            if (!c.is_object()) continue;
            auto cid = c.value("credentialId", "");
            if (cid != credentialIdUuid) continue;
            // counter 既可能是字符串也可能是数字；统一存字符串
            c["counter"] = std::to_string(newCounter);
            found = true;
            break;
        }
        if (!found)
        {
            if (error) *error = L"未找到目标 credentialId";
            return false;
        }
        std::string encoded = Base64Encode(j.dump());
        return EditItem(itemId, encoded, session, error);
    }

    bool CliClient::CreatePasskeyItem(const std::string& itemName,
                                      const std::string& rpId,
                                      const std::string& rpName,
                                      const std::string& userHandleB64Url,
                                      const std::string& userName,
                                      const std::string& userDisplayName,
                                      const std::string& credentialIdUuid,
                                      const std::string& keyValueB64Url,
                                      uint32_t counter,
                                      bool discoverable,
                                      const std::string& session,
                                      std::string& newItemIdOut,
                                      std::wstring* error)
    {
        // 用 ISO 8601 当前时间
        SYSTEMTIME st; GetSystemTime(&st);
        char ts[40];
        std::snprintf(ts, sizeof(ts),
            "%04u-%02u-%02uT%02u:%02u:%02u.000Z",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

        json item;
        item["type"] = 1; // Login
        item["name"] = itemName;
        item["notes"] = nullptr;
        item["favorite"] = false;
        item["fields"] = json::array();
        item["secureNote"] = nullptr;
        item["card"] = nullptr;
        item["identity"] = nullptr;
        item["folderId"] = nullptr;
        item["organizationId"] = nullptr;
        item["collectionIds"] = json::array();
        item["reprompt"] = 0;

        json login = json::object();
        login["username"] = userName;
        login["password"] = nullptr;
        login["totp"] = nullptr;
        json uri = json::object();
        uri["match"] = nullptr;
        uri["uri"] = std::string("https://") + rpId;
        login["uris"] = json::array({ uri });

        json cred = json::object();
        cred["credentialId"] = credentialIdUuid;
        cred["keyType"]      = "public-key";
        cred["keyAlgorithm"] = "ECDSA";
        cred["keyCurve"]     = "P-256";
        cred["keyValue"]     = keyValueB64Url;
        cred["rpId"]         = rpId;
        cred["rpName"]       = rpName;
        cred["userHandle"]   = userHandleB64Url;
        cred["userName"]     = userName;
        cred["userDisplayName"] = userDisplayName;
        cred["counter"]      = std::to_string(counter);
        cred["discoverable"] = discoverable ? "true" : "false";
        cred["creationDate"] = ts;
        login["fido2Credentials"] = json::array({ cred });

        item["login"] = login;

        std::string encoded = Base64Encode(item.dump());
        return CreateItem(encoded, session, newItemIdOut, error);
    }

    std::vector<BitwardenPasskey> CliClient::ParsePasskeys(const std::string& jsonStr,
                                                          bool stripSecrets)
    {
        std::vector<BitwardenPasskey> out;
        json arr;
        try { arr = json::parse(jsonStr); }
        catch (...) { return out; }
        if (!arr.is_array()) return out;

        for (auto& item : arr)
        {
            if (!item.is_object()) continue;
            if (item.value("type", 0) != 1) continue; // 1 = Login
            auto loginIt = item.find("login");
            if (loginIt == item.end() || !loginIt->is_object()) continue;
            auto credsIt = loginIt->find("fido2Credentials");
            if (credsIt == loginIt->end() || !credsIt->is_array()) continue;

            for (auto& c : *credsIt)
            {
                if (!c.is_object()) continue;
                BitwardenPasskey p;
                p.itemId   = NarrowOpt(item, "id");
                p.itemName = WideOpt(item, "name");
                p.rpId     = WideOpt(c, "rpId");
                p.rpName   = WideOpt(c, "rpName");
                if (p.rpName.empty()) p.rpName = p.rpId;
                p.userName        = WideOpt(c, "userName");
                p.userDisplayName = WideOpt(c, "userDisplayName");
                if (p.userName.empty()) p.userName = WideOpt(c, "userHandle");
                if (p.userDisplayName.empty()) p.userDisplayName = p.userName;

                // 必需字段：credentialId 在 Bitwarden 中通常是 UUID 字符串；
                // userHandle 视服务端而定，可能是 base64url 也可能是其他形式。
                p.credentialIdRaw = NarrowOpt(c, "credentialId");
                DecodeIdField(c, "credentialId", p.credentialId);
                DecodeIdField(c, "userHandle", p.userHandle);

                p.keyAlgorithm = NarrowOpt(c, "keyAlgorithm");
                p.keyCurve     = NarrowOpt(c, "keyCurve");
                if (!stripSecrets) p.keyValueRaw = NarrowOpt(c, "keyValue");

                // counter 可能是字符串或数字
                if (auto it = c.find("counter"); it != c.end())
                {
                    if (it->is_number_unsigned()) p.counter = it->get<uint32_t>();
                    else if (it->is_number_integer())
                    {
                        auto v = it->get<int64_t>();
                        p.counter = v < 0 ? 0 : static_cast<uint32_t>(v);
                    }
                    else if (it->is_string())
                    {
                        try { p.counter = static_cast<uint32_t>(std::stoul(it->get<std::string>())); }
                        catch (...) {}
                    }
                }
                // discoverable 同样可能是字符串
                if (auto it = c.find("discoverable"); it != c.end())
                {
                    if (it->is_boolean()) p.discoverable = it->get<bool>();
                    else if (it->is_string())
                    {
                        auto v = it->get<std::string>();
                        std::transform(v.begin(), v.end(), v.begin(), ::tolower);
                        p.discoverable = (v == "true");
                    }
                }

                if (p.credentialId.empty()) continue;
                out.push_back(std::move(p));
            }
        }
        return out;
    }
}
