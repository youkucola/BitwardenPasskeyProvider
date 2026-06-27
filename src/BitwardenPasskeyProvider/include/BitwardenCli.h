#pragma once
//
// Bitwarden CLI 客户端。通过 CreateProcess 调用 bw.exe 完成：
//   - status
//   - login / unlock
//   - list items
//
// 安全注意：
//   * 所有敏感凭据通过环境变量（仅当前进程）传递，绝不写命令行参数；
//   * stdout 仅返回结构化 JSON 给调用方解析；不打印到日志；
//   * 子进程退出后立即覆盖临时 buffer。
//
#include <string>
#include <vector>
#include <optional>
#include <cstdint>

#include <windows.h>

#include "BitwardenPasskey.h"

namespace bwpk::bw
{
    enum class VaultStatus
    {
        Unknown,
        Unauthenticated, // 未登录
        Locked,          // 已登录但未解锁
        Unlocked         // 已解锁，session 可用
    };

    struct StatusInfo
    {
        VaultStatus status = VaultStatus::Unknown;
        std::wstring userEmail;
        std::wstring serverUrl;
    };

    // ApiKey 登录凭据 / unlock 所需 master password
    struct LoginInput
    {
        std::string clientId;       // BW_CLIENTID
        std::string clientSecret;   // BW_CLIENTSECRET
        std::string masterPassword; // unlock 时需要
    };

    class CliClient
    {
    public:
        explicit CliClient(std::wstring bwExePath = L"");

        // 查询当前状态。失败时返回 std::nullopt。
        std::optional<StatusInfo> Status();

        // 使用 API Key 登录。如果已登录，返回 true。
        bool LoginWithApiKey(const LoginInput& input, std::wstring* error = nullptr);

        // 解锁保险库，session key 仅返回；不要持久化。
        bool Unlock(const std::string& masterPassword,
                    std::string& sessionOut,
                    std::wstring* error = nullptr);

        // 强制与服务器同步（可选）
        bool Sync(const std::string& session, std::wstring* error = nullptr);

        // 列出全部 vault items，调用方负责后续 passkey 提取
        bool ListItemsJson(const std::string& session,
                           std::string& jsonOut,
                           std::wstring* error = nullptr);

        // 取单个 item 的完整 JSON（包含 login.fido2Credentials）
        bool GetItemJson(const std::string& itemId,
                         const std::string& session,
                         std::string& jsonOut,
                         std::wstring* error = nullptr);

        // 编辑 item：encodedJson 必须是已 base64 编码的 item JSON
        bool EditItem(const std::string& itemId,
                      const std::string& encodedJson,
                      const std::string& session,
                      std::wstring* error = nullptr);

        // 创建 item：encodedJson 是已 base64 编码的 item JSON。
        // 成功后 newItemIdOut 接收新条目 id。
        bool CreateItem(const std::string& encodedJson,
                        const std::string& session,
                        std::string& newItemIdOut,
                        std::wstring* error = nullptr);

        // 创建带有 FIDO2 passkey 的 login item，已封装编码细节。
        // credentialIdUuid 应是 36 字符的 UUID 字符串；keyValueB64Url 是 base64url(PKCS#8)。
        bool CreatePasskeyItem(const std::string& itemName,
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
                               std::wstring* error = nullptr);

        // 把指定 credentialId(UUID 字符串) 的 fido2 counter 改为 newCounter
        // 并通过 bw edit 写回。失败不抛异常，只通过返回值与 error 报告。
        bool UpdateFido2Counter(const std::string& itemId,
                                const std::string& credentialIdUuid,
                                uint32_t newCounter,
                                const std::string& session,
                                std::wstring* error = nullptr);

        // 从 ListItemsJson 输出中抽取所有 passkey。stripSecrets=true 时不保留 keyValue。
        static std::vector<BitwardenPasskey> ParsePasskeys(const std::string& json,
                                                           bool stripSecrets = false);

    private:
        std::wstring m_bwExe;

        // 实际进程执行；env 形如 NAME=VALUE。stdoutBuf 收集子进程标准输出。
        bool RunBw(const std::vector<std::wstring>& args,
                   const std::vector<std::wstring>& extraEnv,
                   std::string& stdoutBuf,
                   std::wstring* errOut,
                   DWORD* exitCodeOut = nullptr);
    };
}
