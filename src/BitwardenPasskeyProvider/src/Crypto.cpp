#include "Crypto.h"

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <algorithm>
#include <cstring>

#include "Base64.h"
#include "Cbor.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "crypt32.lib")

namespace bwpk::pk
{
    namespace
    {
        // 最小化 ASN.1/DER 解析器：只支持本场景需要的结构体（PKCS#8 PrivateKeyInfo / SEC1 ECPrivateKey）。
        struct DerView
        {
            const uint8_t* p;
            size_t         n;
        };

        // 解析一个 TLV。on success, 返回 tag、设置 valueOut 指向值域、setrest 指向剩余。
        bool ReadTlv(DerView& cur, uint8_t& tag, DerView& valueOut)
        {
            if (cur.n < 2) return false;
            tag = cur.p[0];
            size_t i = 1;
            size_t len = 0;
            if ((cur.p[i] & 0x80) == 0)
            {
                len = cur.p[i];
                ++i;
            }
            else
            {
                size_t nl = cur.p[i] & 0x7F;
                ++i;
                if (nl == 0 || nl > 4 || i + nl > cur.n) return false;
                for (size_t k = 0; k < nl; ++k)
                    len = (len << 8) | cur.p[i + k];
                i += nl;
            }
            if (i + len > cur.n) return false;
            valueOut.p = cur.p + i;
            valueOut.n = len;
            cur.p += i + len;
            cur.n -= i + len;
            return true;
        }

        // 在 DER 里查找包含的 OCTET STRING (tag 0x04) 的 PKCS#8 私钥域
        bool ExtractPrivateKeyOctet(const std::vector<uint8_t>& der,
                                    std::vector<uint8_t>& outOctet)
        {
            DerView all{ der.data(), der.size() };
            uint8_t topTag;
            DerView seq;
            if (!ReadTlv(all, topTag, seq) || topTag != 0x30) return false;
            DerView cur = seq;
            // PrivateKeyInfo ::= SEQUENCE {
            //   version       Version,           -- INTEGER
            //   alg           AlgorithmIdentifier,
            //   privateKey    OCTET STRING,
            //   ...
            // }
            uint8_t tag;
            DerView v;
            if (!ReadTlv(cur, tag, v) || tag != 0x02) return false; // INTEGER version
            if (!ReadTlv(cur, tag, v) || tag != 0x30) return false; // AlgorithmIdentifier
            if (!ReadTlv(cur, tag, v) || tag != 0x04) return false; // OCTET STRING
            outOctet.assign(v.p, v.p + v.n);
            return true;
        }

        // 解析 SEC1 ECPrivateKey ::= SEQUENCE {
        //   version INTEGER,
        //   privateKey OCTET STRING,
        //   parameters [0] EXPLICIT optional,
        //   publicKey  [1] EXPLICIT BIT STRING optional }
        bool ParseSec1EcPrivateKey(const std::vector<uint8_t>& der,
                                   std::vector<uint8_t>& d,
                                   std::vector<uint8_t>& x,
                                   std::vector<uint8_t>& y)
        {
            DerView all{ der.data(), der.size() };
            uint8_t tag;
            DerView seq;
            if (!ReadTlv(all, tag, seq) || tag != 0x30) return false;
            DerView cur = seq;
            DerView v;
            if (!ReadTlv(cur, tag, v) || tag != 0x02) return false; // version
            if (!ReadTlv(cur, tag, v) || tag != 0x04) return false; // privateKey
            d.assign(v.p, v.p + v.n);
            while (cur.n > 0)
            {
                if (!ReadTlv(cur, tag, v)) return false;
                if (tag == 0xA1) // [1] EXPLICIT BIT STRING
                {
                    DerView inner = v;
                    uint8_t innerTag;
                    DerView bit;
                    if (!ReadTlv(inner, innerTag, bit) || innerTag != 0x03) continue;
                    if (bit.n < 2) continue;
                    // BIT STRING 第 0 字节是 unused bits 计数（一般为 0）
                    const uint8_t* pubKey = bit.p + 1;
                    size_t         pubKeyLen = bit.n - 1;
                    // P-256 未压缩公钥：04 || X(32) || Y(32) = 65 字节
                    if (pubKeyLen == 65 && pubKey[0] == 0x04)
                    {
                        x.assign(pubKey + 1, pubKey + 33);
                        y.assign(pubKey + 33, pubKey + 65);
                    }
                }
            }
            return !d.empty();
        }

        // 调整为左侧补零的固定长度
        void LeftPadTo(std::vector<uint8_t>& v, size_t n)
        {
            if (v.size() >= n)
            {
                if (v.size() > n)
                {
                    // 删除最前面多余的 0 字节
                    auto extra = v.size() - n;
                    v.erase(v.begin(), v.begin() + extra);
                }
                return;
            }
            std::vector<uint8_t> tmp(n - v.size(), 0);
            tmp.insert(tmp.end(), v.begin(), v.end());
            v = std::move(tmp);
        }

        // P-256 由私钥 d 推导公钥 (x, y)，使用 NCrypt PKCS#8 import → 导出 ECCPUBLICBLOB
        bool DerivePublicFromD(const std::vector<uint8_t>& d,
                               const std::vector<uint8_t>& pkcs8,
                               std::vector<uint8_t>& xOut,
                               std::vector<uint8_t>& yOut)
        {
            NCRYPT_PROV_HANDLE hProv = 0;
            if (NCryptOpenStorageProvider(&hProv, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS)
                return false;
            NCRYPT_KEY_HANDLE hKey = 0;
            // 导入 PKCS#8 PrivateKeyInfo (NCRYPT_PKCS8_PRIVATE_KEY_BLOB)
            SECURITY_STATUS st = NCryptImportKey(
                hProv, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, nullptr,
                &hKey,
                const_cast<PBYTE>(pkcs8.data()),
                static_cast<DWORD>(pkcs8.size()), 0);
            if (st != ERROR_SUCCESS)
            {
                NCryptFreeObject(hProv);
                return false;
            }
            DWORD cb = 0;
            st = NCryptExportKey(hKey, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr,
                nullptr, 0, &cb, 0);
            if (st != ERROR_SUCCESS || cb < sizeof(BCRYPT_ECCKEY_BLOB) + 64)
            {
                NCryptFreeObject(hKey);
                NCryptFreeObject(hProv);
                return false;
            }
            std::vector<uint8_t> blob(cb);
            st = NCryptExportKey(hKey, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr,
                blob.data(), cb, &cb, 0);
            NCryptFreeObject(hKey);
            NCryptFreeObject(hProv);
            if (st != ERROR_SUCCESS) return false;

            auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
            if (hdr->cbKey != 32) return false;
            const uint8_t* p = blob.data() + sizeof(BCRYPT_ECCKEY_BLOB);
            xOut.assign(p, p + 32);
            yOut.assign(p + 32, p + 64);
            return !d.empty();
        }
    }

    bool ParsePkcs8P256(const std::string& keyValueBase64Url,
                       std::vector<uint8_t>& dOut,
                       std::vector<uint8_t>& xOut,
                       std::vector<uint8_t>& yOut)
    {
        dOut.clear(); xOut.clear(); yOut.clear();
        std::vector<uint8_t> der;
        if (!base64::DecodeAny(keyValueBase64Url, der)) return false;

        std::vector<uint8_t> octet;
        if (!ExtractPrivateKeyOctet(der, octet)) return false;

        std::vector<uint8_t> d, x, y;
        if (!ParseSec1EcPrivateKey(octet, d, x, y)) return false;

        LeftPadTo(d, 32);
        // 没有内嵌公钥时由私钥派生
        if (x.empty() || y.empty())
        {
            if (!DerivePublicFromD(d, der, x, y)) return false;
        }
        LeftPadTo(x, 32);
        LeftPadTo(y, 32);

        dOut = std::move(d);
        xOut = std::move(x);
        yOut = std::move(y);
        return dOut.size() == 32 && xOut.size() == 32 && yOut.size() == 32;
    }

    namespace
    {
        // 把 raw (r||s) 编码为 ASN.1 DER 序列
        std::vector<uint8_t> RawToDer(const uint8_t* sig, size_t n)
        {
            size_t half = n / 2;
            auto wrap = [](const uint8_t* p, size_t len) {
                std::vector<uint8_t> v(p, p + len);
                // 去前导 0（但保留至少 1 字节）
                size_t pos = 0;
                while (pos + 1 < v.size() && v[pos] == 0) ++pos;
                v.erase(v.begin(), v.begin() + pos);
                // 若高位 1 则补 00
                if (!v.empty() && (v[0] & 0x80))
                    v.insert(v.begin(), 0);
                return v;
                };
            auto r = wrap(sig, half);
            auto s = wrap(sig + half, half);

            std::vector<uint8_t> der;
            der.push_back(0x30); // SEQUENCE
            size_t lenContent = 2 + r.size() + 2 + s.size();
            if (lenContent < 0x80)
            {
                der.push_back(static_cast<uint8_t>(lenContent));
            }
            else
            {
                der.push_back(0x81);
                der.push_back(static_cast<uint8_t>(lenContent));
            }
            der.push_back(0x02); // INTEGER
            der.push_back(static_cast<uint8_t>(r.size()));
            der.insert(der.end(), r.begin(), r.end());
            der.push_back(0x02);
            der.push_back(static_cast<uint8_t>(s.size()));
            der.insert(der.end(), s.begin(), s.end());
            return der;
        }
    }

    bool SignP256DerEcdsa(const std::vector<uint8_t>& d,
                          const std::vector<uint8_t>& x,
                          const std::vector<uint8_t>& y,
                          const uint8_t* message,
                          size_t messageLen,
                          std::vector<uint8_t>& signatureDerOut)
    {
        signatureDerOut.clear();
        if (d.size() != 32 || x.size() != 32 || y.size() != 32) return false;

        // 构造 BCRYPT_ECCPRIVATE_BLOB
        std::vector<uint8_t> blob(sizeof(BCRYPT_ECCKEY_BLOB) + 32 * 3);
        auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
        hdr->dwMagic = BCRYPT_ECDSA_PRIVATE_P256_MAGIC;
        hdr->cbKey   = 32;
        uint8_t* body = blob.data() + sizeof(BCRYPT_ECCKEY_BLOB);
        std::memcpy(body,          x.data(), 32);
        std::memcpy(body + 32,     y.data(), 32);
        std::memcpy(body + 64,     d.data(), 32);

        BCRYPT_ALG_HANDLE hAlg = nullptr;
        NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0);
        if (st != 0) return false;

        BCRYPT_KEY_HANDLE hKey = nullptr;
        st = BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPRIVATE_BLOB, &hKey,
            blob.data(), static_cast<ULONG>(blob.size()), 0);
        if (st != 0)
        {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        uint8_t hash[32];
        ULONG hashed = 0;
        BCRYPT_ALG_HANDLE hSha = nullptr;
        if (BCryptOpenAlgorithmProvider(&hSha, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0)
        {
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }
        BCRYPT_HASH_HANDLE hHash = nullptr;
        bool ok = false;
        if (BCryptCreateHash(hSha, &hHash, nullptr, 0, nullptr, 0, 0) == 0)
        {
            BCryptHashData(hHash, const_cast<PUCHAR>(message), static_cast<ULONG>(messageLen), 0);
            BCryptFinishHash(hHash, hash, sizeof(hash), 0);
            ok = true;
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hSha, 0);
        hashed = sizeof(hash);
        if (!ok)
        {
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        ULONG sigLen = 0;
        st = BCryptSignHash(hKey, nullptr, hash, hashed, nullptr, 0, &sigLen, 0);
        if (st != 0 || sigLen == 0)
        {
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }
        std::vector<uint8_t> raw(sigLen);
        st = BCryptSignHash(hKey, nullptr, hash, hashed,
            raw.data(), sigLen, &sigLen, 0);
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        if (st != 0) return false;

        signatureDerOut = RawToDer(raw.data(), sigLen);
        return !signatureDerOut.empty();
    }

    std::vector<uint8_t> BuildCoseEs256PublicKey(const std::vector<uint8_t>& x,
                                                 const std::vector<uint8_t>& y)
    {
        // COSE_Key map:
        //   1 (kty) = 2 (EC2)
        //   3 (alg) = -7 (ES256)
        //  -1 (crv) = 1 (P-256)
        //  -2 (x)   = X bytes
        //  -3 (y)   = Y bytes
        cbor::Encoder enc;
        enc.MapHead(5);
        enc.Int(1);  enc.Int(2);
        enc.Int(3);  enc.Int(-7);
        enc.Int(-1); enc.Int(1);
        enc.Int(-2); enc.Bytes(x);
        enc.Int(-3); enc.Bytes(y);
        return enc.take();
    }

    bool GenerateP256(std::vector<uint8_t>& dOut,
                      std::vector<uint8_t>& xOut,
                      std::vector<uint8_t>& yOut)
    {
        dOut.clear(); xOut.clear(); yOut.clear();
        BCRYPT_ALG_HANDLE hAlg = nullptr;
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0)
            return false;
        BCRYPT_KEY_HANDLE hKey = nullptr;
        NTSTATUS st = BCryptGenerateKeyPair(hAlg, &hKey, 256, 0);
        if (st == 0) st = BCryptFinalizeKeyPair(hKey, 0);
        if (st != 0) { if (hKey) BCryptDestroyKey(hKey); BCryptCloseAlgorithmProvider(hAlg, 0); return false; }

        ULONG cb = 0;
        st = BCryptExportKey(hKey, nullptr, BCRYPT_ECCPRIVATE_BLOB, nullptr, 0, &cb, 0);        if (st != 0 || cb < sizeof(BCRYPT_ECCKEY_BLOB) + 96)
        {
            BCryptDestroyKey(hKey); BCryptCloseAlgorithmProvider(hAlg, 0); return false;
        }
        std::vector<uint8_t> blob(cb);
        ULONG cbOut = 0;
        st = BCryptExportKey(hKey, nullptr, BCRYPT_ECCPRIVATE_BLOB,
            blob.data(), cb, &cbOut, 0);
        BCryptDestroyKey(hKey);
        BCryptCloseAlgorithmProvider(hAlg, 0);
        if (st != 0) return false;
        cb = cbOut;

        auto* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
        if (hdr->cbKey != 32) return false;
        const uint8_t* body = blob.data() + sizeof(BCRYPT_ECCKEY_BLOB);
        xOut.assign(body,      body + 32);
        yOut.assign(body + 32, body + 64);
        dOut.assign(body + 64, body + 96);
        return true;
    }

    namespace
    {
        // base64url（无 padding）
        std::string Base64UrlNoPad(const std::vector<uint8_t>& bytes)
        {
            static constexpr char kAlpha[] =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz"
                "0123456789-_";
            std::string out;
            out.reserve((bytes.size() + 2) / 3 * 4);
            uint32_t buf = 0;
            int bits = 0;
            for (uint8_t c : bytes)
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
            return out;
        }

        // 写 ASN.1 DER length（短/长形式）
        void AppendDerLen(std::vector<uint8_t>& out, size_t len)
        {
            if (len < 0x80)
            {
                out.push_back(static_cast<uint8_t>(len));
            }
            else if (len <= 0xFF)
            {
                out.push_back(0x81);
                out.push_back(static_cast<uint8_t>(len));
            }
            else
            {
                out.push_back(0x82);
                out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
                out.push_back(static_cast<uint8_t>(len & 0xFF));
            }
        }

        // INTEGER 0
        void AppendDerIntZero(std::vector<uint8_t>& out)
        {
            out.push_back(0x02); out.push_back(0x01); out.push_back(0x00);
        }
    }

    std::string EncodeP256Pkcs8Base64Url(const std::vector<uint8_t>& d,
                                         const std::vector<uint8_t>& x,
                                         const std::vector<uint8_t>& y)
    {
        if (d.size() != 32 || x.size() != 32 || y.size() != 32) return {};

        // ECPrivateKey (RFC 5915):
        //   SEQUENCE {
        //     version INTEGER (1),
        //     privateKey OCTET STRING (d),
        //     [0] OID prime256v1,
        //     [1] BIT STRING (uncompressed public key: 04 || X || Y)
        //   }
        std::vector<uint8_t> ecBody;
        // version = 1
        ecBody.push_back(0x02); ecBody.push_back(0x01); ecBody.push_back(0x01);
        // privateKey OCTET STRING
        ecBody.push_back(0x04); ecBody.push_back(32);
        ecBody.insert(ecBody.end(), d.begin(), d.end());

        // [0] parameters: OID 1.2.840.10045.3.1.7 = prime256v1
        // OID DER: 06 08 2A 86 48 CE 3D 03 01 07
        const uint8_t kOidPrime256v1[] = {
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
        };
        ecBody.push_back(0xA0);
        AppendDerLen(ecBody, sizeof(kOidPrime256v1));
        ecBody.insert(ecBody.end(), kOidPrime256v1, kOidPrime256v1 + sizeof(kOidPrime256v1));

        // [1] BIT STRING containing uncompressed public key
        std::vector<uint8_t> bitStringInner;
        bitStringInner.push_back(0x00); // 未使用 bits = 0
        bitStringInner.push_back(0x04); // uncompressed prefix
        bitStringInner.insert(bitStringInner.end(), x.begin(), x.end());
        bitStringInner.insert(bitStringInner.end(), y.begin(), y.end());
        std::vector<uint8_t> bitStringWrap;
        bitStringWrap.push_back(0x03);
        AppendDerLen(bitStringWrap, bitStringInner.size());
        bitStringWrap.insert(bitStringWrap.end(), bitStringInner.begin(), bitStringInner.end());
        ecBody.push_back(0xA1);
        AppendDerLen(ecBody, bitStringWrap.size());
        ecBody.insert(ecBody.end(), bitStringWrap.begin(), bitStringWrap.end());

        std::vector<uint8_t> ecPrivateKeyDer;
        ecPrivateKeyDer.push_back(0x30);
        AppendDerLen(ecPrivateKeyDer, ecBody.size());
        ecPrivateKeyDer.insert(ecPrivateKeyDer.end(), ecBody.begin(), ecBody.end());

        // PrivateKeyInfo (RFC 5208):
        //   SEQUENCE {
        //     version INTEGER (0),
        //     AlgorithmIdentifier { OID 1.2.840.10045.2.1 (ecPublicKey), OID prime256v1 },
        //     OCTET STRING (ECPrivateKey DER)
        //   }
        // AlgorithmIdentifier 完整 DER:
        //   30 13 06 07 2A 86 48 CE 3D 02 01  06 08 2A 86 48 CE 3D 03 01 07
        const uint8_t kAlgIdEcdsaP256[] = {
            0x30, 0x13,
            0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
        };

        std::vector<uint8_t> body;
        AppendDerIntZero(body);
        body.insert(body.end(), kAlgIdEcdsaP256, kAlgIdEcdsaP256 + sizeof(kAlgIdEcdsaP256));
        body.push_back(0x04);
        AppendDerLen(body, ecPrivateKeyDer.size());
        body.insert(body.end(), ecPrivateKeyDer.begin(), ecPrivateKeyDer.end());

        std::vector<uint8_t> pkcs8;
        pkcs8.push_back(0x30);
        AppendDerLen(pkcs8, body.size());
        pkcs8.insert(pkcs8.end(), body.begin(), body.end());

        return Base64UrlNoPad(pkcs8);
    }
}
