#pragma once
//
// 把 Bitwarden 中存放的 ECDSA P-256 私钥 (keyValue, base64url(PKCS#8)) 导入到
// Windows CNG (BCryptImportKeyPair) 并执行 SHA-256/ECDSA 签名。
//
// 同时提供 P-256 私钥 → COSE 公钥 CBOR 的导出辅助。
//
#include <vector>
#include <string>
#include <cstdint>

namespace bwpk::pk
{
    // 从 Bitwarden keyValue（base64url 编码的 PKCS#8 DER）解析得到 (d, x, y)，
    // 其中 d 是 32 字节标量，x / y 是 P-256 公钥坐标。
    //
    // 解析成功返回 true。
    bool ParsePkcs8P256(const std::string& keyValueBase64Url,
                        std::vector<uint8_t>& dOut,
                        std::vector<uint8_t>& xOut,
                        std::vector<uint8_t>& yOut);

    // 用解析得到的 P-256 私钥对消息 message 做 SHA-256/ECDSA 签名，
    // 返回 ASN.1 DER 编码的 (r, s)。WebAuthn 要求 packed 模式签名为 DER。
    bool SignP256DerEcdsa(const std::vector<uint8_t>& d,
                          const std::vector<uint8_t>& x,
                          const std::vector<uint8_t>& y,
                          const uint8_t* message,
                          size_t messageLen,
                          std::vector<uint8_t>& signatureDerOut);

    // 构造 P-256 公钥的 COSE_Key（CBOR map）字节串
    std::vector<uint8_t> BuildCoseEs256PublicKey(const std::vector<uint8_t>& x,
                                                 const std::vector<uint8_t>& y);
}
