#pragma once
//
// Base64 / Base64Url 编解码。Bitwarden 的 credentialId、userHandle、keyValue 普遍使用 base64url。
//
#include <string>
#include <vector>
#include <cstdint>

namespace bwpk::base64
{
    // 标准 base64 解码，容忍换行、URL 安全字符与缺省 padding。
    bool DecodeAny(const std::string& input, std::vector<uint8_t>& out);

    // base64url 编码（无 padding）
    std::string EncodeUrl(const uint8_t* data, size_t size);

    inline std::string EncodeUrl(const std::vector<uint8_t>& data)
    {
        return EncodeUrl(data.data(), data.size());
    }
}
