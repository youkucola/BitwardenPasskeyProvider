#pragma once
//
// CBOR 极简编码器，仅覆盖本项目需要的子集：
//   - unsigned int / negative int
//   - byte string
//   - text string
//   - array / map
//
// CBOR 规范见 RFC 8949。
//
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>

namespace bwpk::cbor
{
    class Encoder
    {
    public:
        const std::vector<uint8_t>& data() const { return m_buf; }
        std::vector<uint8_t>        take()       { return std::move(m_buf); }

        void AppendHead(uint8_t majorType, uint64_t value)
        {
            uint8_t mt = static_cast<uint8_t>(majorType << 5);
            if (value < 24)
            {
                m_buf.push_back(mt | static_cast<uint8_t>(value));
            }
            else if (value <= 0xFFu)
            {
                m_buf.push_back(mt | 24);
                m_buf.push_back(static_cast<uint8_t>(value));
            }
            else if (value <= 0xFFFFu)
            {
                m_buf.push_back(mt | 25);
                m_buf.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
                m_buf.push_back(static_cast<uint8_t>(value & 0xFF));
            }
            else if (value <= 0xFFFFFFFFu)
            {
                m_buf.push_back(mt | 26);
                for (int i = 3; i >= 0; --i)
                    m_buf.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFF));
            }
            else
            {
                m_buf.push_back(mt | 27);
                for (int i = 7; i >= 0; --i)
                    m_buf.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFF));
            }
        }

        void Unsigned(uint64_t v) { AppendHead(0, v); }
        void Negative(int64_t v)
        {
            // CBOR 中负整数 mt=1，value = -1 - n
            uint64_t enc = static_cast<uint64_t>(-1 - v);
            AppendHead(1, enc);
        }
        void Int(int64_t v)
        {
            if (v >= 0) Unsigned(static_cast<uint64_t>(v));
            else        Negative(v);
        }

        void Bytes(const uint8_t* p, size_t n)
        {
            AppendHead(2, n);
            m_buf.insert(m_buf.end(), p, p + n);
        }
        void Bytes(const std::vector<uint8_t>& b) { Bytes(b.data(), b.size()); }

        void Text(const std::string& s)
        {
            AppendHead(3, s.size());
            m_buf.insert(m_buf.end(), s.begin(), s.end());
        }

        void ArrayHead(size_t n) { AppendHead(4, n); }
        void MapHead(size_t n)   { AppendHead(5, n); }

        void Bool(bool b)
        {
            m_buf.push_back(b ? 0xF5 : 0xF4); // simple value 21/20
        }

    private:
        std::vector<uint8_t> m_buf;
    };
}
