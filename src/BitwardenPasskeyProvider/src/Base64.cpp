#include "Base64.h"

#include <array>
#include <cstdint>

namespace bwpk::base64
{
    namespace
    {
        constexpr int kInvalid = -1;
        constexpr int kPad = -2;
        constexpr int kSkip = -3;

        // 解析单个字符；同时接受标准与 URL 安全表，忽略空白
        int DecodeChar(char c)
        {
            if (c >= 'A' && c <= 'Z') return c - 'A';
            if (c >= 'a' && c <= 'z') return c - 'a' + 26;
            if (c >= '0' && c <= '9') return c - '0' + 52;
            if (c == '+' || c == '-') return 62;
            if (c == '/' || c == '_') return 63;
            if (c == '=')                  return kPad;
            if (c == ' ' || c == '\r' || c == '\n' || c == '\t') return kSkip;
            return kInvalid;
        }

        constexpr char kUrlAlphabet[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "abcdefghijklmnopqrstuvwxyz"
            "0123456789-_";
    }

    bool DecodeAny(const std::string& input, std::vector<uint8_t>& out)
    {
        out.clear();
        out.reserve(input.size() * 3 / 4 + 4);

        uint32_t buf = 0;
        int bits = 0;
        bool sawPad = false;
        for (char c : input)
        {
            int v = DecodeChar(c);
            if (v == kSkip) continue;
            if (v == kPad)
            {
                sawPad = true;
                continue;
            }
            if (v == kInvalid) return false;
            if (sawPad) return false; // padding 后再出现实数据 → 输入非法
            buf = (buf << 6) | static_cast<uint32_t>(v);
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                out.push_back(static_cast<uint8_t>((buf >> bits) & 0xFF));
            }
        }
        // 剩余 bits 必须是 0/2/4，多于 8 已在循环中消耗
        if (bits >= 8) return false;
        return true;
    }

    std::string EncodeUrl(const uint8_t* data, size_t size)
    {
        std::string out;
        out.reserve((size + 2) / 3 * 4);
        uint32_t buf = 0;
        int bits = 0;
        for (size_t i = 0; i < size; ++i)
        {
            buf = (buf << 8) | data[i];
            bits += 8;
            while (bits >= 6)
            {
                bits -= 6;
                out.push_back(kUrlAlphabet[(buf >> bits) & 0x3F]);
            }
        }
        if (bits > 0)
        {
            out.push_back(kUrlAlphabet[(buf << (6 - bits)) & 0x3F]);
        }
        return out;
    }
}
