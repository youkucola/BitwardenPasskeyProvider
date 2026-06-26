#pragma once
//
// 极简 UTF-8 / UTF-16 互转工具（仅依赖 Win32 MultiByteToWideChar）
//
#include <string>
#include <string_view>
#include <windows.h>

namespace bwpk::str
{
    inline std::wstring Widen(std::string_view utf8)
    {
        if (utf8.empty()) return {};
        int n = MultiByteToWideChar(CP_UTF8, 0,
            utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
        std::wstring out(static_cast<size_t>(n), L'\0');
        MultiByteToWideChar(CP_UTF8, 0,
            utf8.data(), static_cast<int>(utf8.size()), out.data(), n);
        return out;
    }

    inline std::string Narrow(std::wstring_view wide)
    {
        if (wide.empty()) return {};
        int n = WideCharToMultiByte(CP_UTF8, 0,
            wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
        std::string out(static_cast<size_t>(n), '\0');
        WideCharToMultiByte(CP_UTF8, 0,
            wide.data(), static_cast<int>(wide.size()), out.data(), n, nullptr, nullptr);
        return out;
    }
}
