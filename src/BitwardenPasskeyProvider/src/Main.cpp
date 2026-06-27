#include <windows.h>
#include <objbase.h>
#include <combaseapi.h>
#include <unknwn.h>
#include <pluginauthenticator.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "BitwardenCli.h"
#include "PasskeyProviderCom.h"
#include "PluginConfig.h"
#include "PluginRegistrationManager.h"
#include "StringUtil.h"
#include "WebAuthnDynamic.h"
#include "third_party/json.hpp"

namespace bwpk
{
    // ---------------------------------------------------------
    // 模式一：被 Windows 通过 COM 激活，作为 OutOfProc Server 运行
    // ---------------------------------------------------------
    static int RunComServer()
    {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(hr)) return 1;

        // 注册 ClassObject
        auto* factory = new PasskeyProviderFactory();
        DWORD cookie = 0;
        hr = CoRegisterClassObject(kPluginClsid,
            static_cast<IClassFactory*>(factory),
            CLSCTX_LOCAL_SERVER,
            REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED,
            &cookie);
        if (FAILED(hr))
        {
            factory->Release();
            CoUninitialize();
            return 2;
        }
        CoResumeClassObjects();

        // 通过命名事件实现可控退出：Windows 调用完成后会释放 factory；
        // 这里使用一个不会触发的 Wait 来作为默认行为；
        // OutOfProc COM server 一般在引用计数为 0 时由 OLE 触发 CoSuspendClassObjects 后退出。
        // 为简单起见保持 5 分钟最大存活时间。
        Sleep(5 * 60 * 1000);

        CoRevokeClassObject(cookie);
        factory->Release();
        CoUninitialize();
        return 0;
    }

    // ---------------------------------------------------------
    // 模式二：管理 CLI。提供 register / unregister / status / sync / list
    // ---------------------------------------------------------
    static bool g_quietStdio = false;
    static void AppendLog(const std::string& line);

    static void PrintLine(const std::wstring& s)
    {
        if (g_quietStdio)
        {
            AppendLog("info: " + str::Narrow(s) + "\n");
            return;
        }
        auto utf8 = str::Narrow(s);
        std::fwrite(utf8.data(), 1, utf8.size(), stdout);
        std::fputc('\n', stdout);
    }
    static void PrintErr(const std::wstring& s)
    {
        if (g_quietStdio)
        {
            AppendLog("err: " + str::Narrow(s) + "\n");
            return;
        }
        auto utf8 = str::Narrow(s);
        std::fwrite(utf8.data(), 1, utf8.size(), stderr);
        std::fputc('\n', stderr);
    }

    static void PrintUsage()
    {
        PrintLine(L"Bitwarden Passkey Provider 管理工具");
        PrintLine(L"用法:");
        PrintLine(L"  BitwardenPasskeyProvider.exe register     注册插件到 Windows");
        PrintLine(L"  BitwardenPasskeyProvider.exe unregister   卸载插件");
        PrintLine(L"  BitwardenPasskeyProvider.exe status       查询注册/启用状态");
        PrintLine(L"  BitwardenPasskeyProvider.exe bw-status    查询 Bitwarden CLI 状态");
        PrintLine(L"  BitwardenPasskeyProvider.exe bw-list      解锁并打印 Bitwarden passkey 摘要");
        PrintLine(L"  BitwardenPasskeyProvider.exe sync         拉取 Bitwarden passkey 并同步 metadata");
        PrintLine(L"");
        PrintLine(L"敏感凭据通过环境变量传入：");
        PrintLine(L"  BW_CLIENTID, BW_CLIENTSECRET   (API Key 登录)");
        PrintLine(L"  BW_PASSWORD                    (解锁保险库)");
    }

    static std::string EnvUtf8(const wchar_t* name)
    {
        wchar_t buf[4096];
        DWORD n = GetEnvironmentVariableW(name, buf, _countof(buf));
        if (n == 0 || n >= _countof(buf)) return {};
        return str::Narrow(std::wstring(buf, buf + n));
    }

    static std::string ReadAllFile(const std::wstring& path)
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

    // 如果环境变量没给 BW_CLIENTID/BW_CLIENTSECRET/BW_PASSWORD，
    // 尝试从 %USERPROFILE%\.narrafork\secrets\bitwarden.json 读取。
    // 这是为了在 AppX 协议激活时也能拿到凭据（包上下文环境变量与父进程不共享）。
    static void TryLoadSecretsFile()
    {
        if (!EnvUtf8(L"BW_CLIENTID").empty()
            && !EnvUtf8(L"BW_CLIENTSECRET").empty()
            && !EnvUtf8(L"BW_PASSWORD").empty())
            return;

        wchar_t up[MAX_PATH];
        if (!GetEnvironmentVariableW(L"USERPROFILE", up, MAX_PATH)) return;
        std::wstring p = std::wstring(up)
            + L"\\.narrafork\\secrets\\bitwarden.json";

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

    // 解锁/登录，得到 session（不会打印）
    static bool EnsureSession(bw::CliClient& cli, std::string& session, std::wstring& err)
    {
        auto st = cli.Status();
        if (!st) { err = L"无法获取 bw status"; return false; }
        if (st->status == bw::VaultStatus::Unauthenticated)
        {
            bw::LoginInput in;
            in.clientId = EnvUtf8(L"BW_CLIENTID");
            in.clientSecret = EnvUtf8(L"BW_CLIENTSECRET");
            if (in.clientId.empty() || in.clientSecret.empty())
            {
                err = L"未登录，需提供 BW_CLIENTID/BW_CLIENTSECRET 环境变量";
                return false;
            }
            if (!cli.LoginWithApiKey(in, &err)) return false;
            st = cli.Status();
        }
        if (!st) { err = L"login 后仍无法获取状态"; return false; }
        if (st->status == bw::VaultStatus::Locked)
        {
            std::string pwd = EnvUtf8(L"BW_PASSWORD");
            if (pwd.empty()) { err = L"保险库已锁定，需要 BW_PASSWORD 环境变量"; return false; }
            if (!cli.Unlock(pwd, session, &err)) return false;
        }
        else if (st->status == bw::VaultStatus::Unlocked)
        {
            // 已解锁，但 CLI 进程不会自动持有 session；只能通过外部 BW_SESSION 复用，
            // 否则只能再次 unlock。
            session = EnvUtf8(L"BW_SESSION");
            if (session.empty())
            {
                std::string pwd = EnvUtf8(L"BW_PASSWORD");
                if (pwd.empty())
                {
                    err = L"BW_SESSION 不可用且未提供 BW_PASSWORD";
                    return false;
                }
                if (!cli.Unlock(pwd, session, &err)) return false;
            }
        }
        return !session.empty();
    }

    static std::wstring LogPath()
    {
        wchar_t buf[MAX_PATH];
        DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) return L"register.log";
        std::wstring p(buf, buf + n);
        p += L"\\BitwardenPasskeyProvider";
        CreateDirectoryW(p.c_str(), nullptr);
        p += L"\\register.log";
        return p;
    }

    static void AppendLog(const std::string& line)
    {
        auto p = LogPath();
        FILE* f = nullptr;
        _wfopen_s(&f, p.c_str(), L"a");
        if (f) { fwrite(line.data(), 1, line.size(), f); fclose(f); }
    }

    static int CmdRegister()
    {
        std::wstring err;
        if (!PluginRegistrationManager::Instance().Register(&err))
        {
            PrintErr(L"注册失败: " + err);
            AppendLog("register failed: " + str::Narrow(err) + "\n");
            return 1;
        }
        PrintLine(L"已注册。请在 设置 > 账户 > 通行密钥 > 高级 中启用本 Provider。");
        AppendLog("register ok\n");
        return 0;
    }
    static int CmdUnregister()
    {
        std::wstring err;
        if (!PluginRegistrationManager::Instance().Unregister(&err))
        {
            PrintErr(L"卸载失败: " + err);
            return 1;
        }
        PrintLine(L"已卸载。");
        return 0;
    }

    static int CmdUnregisterCustom(const std::wstring& clsidStr)
    {
        // 通过动态加载直接卸载指定 CLSID，用于换 GUID 时清理旧注册。
        const dynapi::Fns* fns = nullptr;
        if (!dynapi::EnsureLoaded(&fns))
        {
            PrintErr(L"webauthn.dll 不可用");
            return 1;
        }
        std::wstring wrapped = (!clsidStr.empty() && clsidStr.front() == L'{')
            ? clsidStr : (L"{" + clsidStr + L"}");
        GUID g{};
        if (FAILED(CLSIDFromString(wrapped.c_str(), &g)))
        {
            PrintErr(L"非法 CLSID 字符串");
            return 1;
        }
        HRESULT hr = fns->RemoveAuthenticator(g);
        if (FAILED(hr))
        {
            wchar_t hex[16];
            std::swprintf(hex, 16, L"0x%08X", static_cast<unsigned>(hr));
            PrintErr(L"卸载失败 hr=" + std::wstring(hex));
            AppendLog("unregister-clsid failed: " + str::Narrow(clsidStr)
                      + " hr=" + std::to_string(static_cast<unsigned>(hr)) + "\n");
            return 1;
        }
        PrintLine(L"已卸载指定 CLSID。");
        AppendLog("unregister-clsid ok: " + str::Narrow(clsidStr) + "\n");
        return 0;
    }
    static int CmdStatus()
    {
        auto s = PluginRegistrationManager::Instance().QueryState();
        std::wstring text = L"插件状态: ";
        switch (s)
        {
        case PluginRegState::Enabled:      text += L"Enabled"; break;
        case PluginRegState::Disabled:     text += L"Disabled (已注册但未启用)"; break;
        case PluginRegState::Unregistered: text += L"Unregistered"; break;
        }
        PrintLine(text);
        return 0;
    }
    static int CmdBwStatus()
    {
        bw::CliClient cli;
        auto s = cli.Status();
        if (!s) { PrintErr(L"获取 bw status 失败"); return 1; }
        std::wstring line = L"Bitwarden 状态: ";
        switch (s->status)
        {
        case bw::VaultStatus::Unauthenticated: line += L"unauthenticated"; break;
        case bw::VaultStatus::Locked:          line += L"locked"; break;
        case bw::VaultStatus::Unlocked:        line += L"unlocked"; break;
        default:                                line += L"unknown"; break;
        }
        if (!s->userEmail.empty()) { line += L"  user="; line += s->userEmail; }
        if (!s->serverUrl.empty()) { line += L"  server="; line += s->serverUrl; }
        PrintLine(line);
        return 0;
    }
    static int CmdBwList()
    {
        bw::CliClient cli;
        std::wstring err;
        std::string session;
        if (!EnsureSession(cli, session, err)) { PrintErr(err); return 1; }
        std::string js;
        if (!cli.ListItemsJson(session, js, &err)) { PrintErr(err); return 1; }
        auto list = bw::CliClient::ParsePasskeys(js, /*stripSecrets=*/true);
        PrintLine(L"发现 " + std::to_wstring(list.size()) + L" 个 passkey:");
        for (auto& p : list)
        {
            std::wstring line = L"- ";
            line += p.itemName;
            line += L"  rp=";  line += p.rpId;
            line += L"  user="; line += p.userName;
            line += L"  counter=" + std::to_wstring(p.counter);
            line += L"  credId(" + std::to_wstring(p.credentialId.size()) + L"B)";
            PrintLine(line);
        }
        return 0;
    }
    static int CmdSync()
    {
        TryLoadSecretsFile();
        bw::CliClient cli;
        std::wstring err;
        std::string session;
        if (!EnsureSession(cli, session, err))
        {
            PrintErr(err);
            AppendLog("sync session: " + str::Narrow(err) + "\n");
            return 1;
        }
        std::string js;
        if (!cli.ListItemsJson(session, js, &err))
        {
            PrintErr(err);
            AppendLog("sync list: " + str::Narrow(err) + "\n");
            return 1;
        }
        auto list = bw::CliClient::ParsePasskeys(js, /*stripSecrets=*/true);
        if (!PluginRegistrationManager::Instance().SyncCredentials(list, &err))
        {
            PrintErr(err);
            AppendLog("sync write: " + str::Narrow(err) + "\n");
            return 1;
        }
        PrintLine(L"已同步 " + std::to_wstring(list.size()) + L" 条 passkey 元数据到 Windows。");
        AppendLog("sync ok count=" + std::to_string(list.size()) + "\n");
        return 0;
    }
}

int wmain(int argc, wchar_t** argv)
{
    using namespace bwpk;

    // 判断当前是否为自动激活（COM 激活或协议跳转）：
    //  -PluginActivated  : ComServer 激活
    //  bwpasskeyprov:... : protocol activation
    bool autoActivated = false;
    for (int i = 1; i < argc; ++i)
    {
        if (wcscmp(argv[i], kPluginActivatedArg) == 0)
        { autoActivated = true; break; }
        if (wcsncmp(argv[i], L"bwpasskeyprov:", 14) == 0)
        { autoActivated = true; break; }
    }
    // 自动激活时立刻隐藏控制台窗口（如果父进程给我们附了一个），
    // 并释放控制台句柄，避免后续 fwrite stdout 触发输出。
    if (autoActivated)
    {
        g_quietStdio = true;
        if (HWND hwnd = GetConsoleWindow()) ShowWindow(hwnd, SW_HIDE);
        FreeConsole();
    }
    else
    {
        // GUI 子系统下默认没有 stdout/stderr。
        // 1. 如果父进程已经把 stdout 重定向到文件/管道，stdout 句柄已可用；
        // 2. 否则尝试 attach 到父终端的 console；
        // 3. 都失败则把 PrintLine/PrintErr 走日志文件。
        HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
        bool stdoutValid = hOut != INVALID_HANDLE_VALUE && hOut != nullptr;
        if (!stdoutValid && AttachConsole(ATTACH_PARENT_PROCESS))
        {
            FILE* dummy = nullptr;
            freopen_s(&dummy, "CONOUT$", "w", stdout);
            freopen_s(&dummy, "CONOUT$", "w", stderr);
            SetConsoleOutputCP(CP_UTF8);
            stdoutValid = true;
        }
        if (!stdoutValid)
        {
            g_quietStdio = true;
        }
        else
        {
            SetConsoleOutputCP(CP_UTF8);
        }
    }

    for (int i = 1; i < argc; ++i)
    {
        if (wcscmp(argv[i], kPluginActivatedArg) == 0)
            return RunComServer();
    }

    if (argc < 2) { PrintUsage(); return 0; }
    std::wstring cmd = argv[1];
    std::wstring extraArg;

    // Protocol activation：argv[1] 形如 "bwpasskeyprov:register" 或
    // "bwpasskeyprov:unregister-clsid?{GUID}"
    if (cmd.rfind(L"bwpasskeyprov:", 0) == 0)
    {
        cmd = cmd.substr(14);
        // 子参数用 '?' 分隔
        auto pos = cmd.find(L'?');
        if (pos != std::wstring::npos)
        {
            extraArg = cmd.substr(pos + 1);
            cmd = cmd.substr(0, pos);
        }
    }

    if (cmd == L"register")    return CmdRegister();
    if (cmd == L"unregister")  return CmdUnregister();
    if (cmd == L"unregister-clsid")
    {
        // 来源可以是 argv[2]（直接 CLI）或 extraArg（协议激活）
        std::wstring clsid = (argc >= 3) ? std::wstring(argv[2]) : extraArg;
        if (clsid.empty()) { PrintErr(L"用法: unregister-clsid <CLSID>"); return 1; }
        return CmdUnregisterCustom(clsid);
    }
    if (cmd == L"status")      return CmdStatus();
    if (cmd == L"bw-status")   return CmdBwStatus();
    if (cmd == L"bw-list")     return CmdBwList();
    if (cmd == L"sync")        return CmdSync();
    if (cmd == L"server")      return RunComServer();

    PrintUsage();
    return 1;
}
