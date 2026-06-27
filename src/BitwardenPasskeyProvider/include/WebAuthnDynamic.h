#pragma once
//
// Dynamic loader for WebAuthN Plugin APIs.
//
// 这些符号在 Windows SDK 10.0.26100.0 的 webauthn.lib 中**未导出**，
// 但实际在 Windows 11 24H2+ 系统上的 webauthn.dll 中存在。
// 因此通过 LoadLibrary / GetProcAddress 在运行期解析。
//
// 调用前必须先调用 EnsureLoaded() 检查可用性。
//
#include <windows.h>
#include <webauthn.h>
#include <webauthnplugin.h>

namespace bwpk::dynapi
{
    // 函数指针类型 —— 与 SDK 中的签名保持一致
    using PFN_WebAuthNPluginGetAuthenticatorState =
        HRESULT (WINAPI*)(REFCLSID, AUTHENTICATOR_STATE*);
    using PFN_WebAuthNPluginAddAuthenticator =
        HRESULT (WINAPI*)(PCWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS,
                          PWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE*);
    using PFN_WebAuthNPluginFreeAddAuthenticatorResponse =
        void (WINAPI*)(PWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE);
    using PFN_WebAuthNPluginRemoveAuthenticator =
        HRESULT (WINAPI*)(REFCLSID);
    using PFN_WebAuthNPluginAuthenticatorAddCredentials =
        HRESULT (WINAPI*)(REFCLSID, DWORD, PCWEBAUTHN_PLUGIN_CREDENTIAL_DETAILS);
    using PFN_WebAuthNPluginAuthenticatorRemoveAllCredentials =
        HRESULT (WINAPI*)(REFCLSID);

    using PFN_DecodeGetAssertionRequest =
        HRESULT (WINAPI*)(DWORD, const BYTE*,
                          EXPERIMENTAL_PWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST*);
    using PFN_FreeDecodedGetAssertionRequest =
        void (WINAPI*)(EXPERIMENTAL_PWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST);
    using PFN_EncodeGetAssertionResponse =
        HRESULT (WINAPI*)(EXPERIMENTAL_PCWEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE,
                          DWORD*, BYTE**);

    using PFN_DecodeMakeCredentialRequest =
        HRESULT (WINAPI*)(DWORD, const BYTE*,
                          EXPERIMENTAL_PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST*);
    using PFN_FreeDecodedMakeCredentialRequest =
        void (WINAPI*)(EXPERIMENTAL_PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST);
    using PFN_EncodeMakeCredentialResponse =
        HRESULT (WINAPI*)(PCWEBAUTHN_CREDENTIAL_ATTESTATION, DWORD*, BYTE**);

    struct Fns
    {
        PFN_WebAuthNPluginGetAuthenticatorState              GetAuthenticatorState = nullptr;
        PFN_WebAuthNPluginAddAuthenticator                   AddAuthenticator      = nullptr;
        PFN_WebAuthNPluginFreeAddAuthenticatorResponse       FreeAddResponse       = nullptr;
        PFN_WebAuthNPluginRemoveAuthenticator                RemoveAuthenticator   = nullptr;
        PFN_WebAuthNPluginAuthenticatorAddCredentials        AddCredentials        = nullptr;
        PFN_WebAuthNPluginAuthenticatorRemoveAllCredentials  RemoveAllCredentials  = nullptr;
        // 编解码函数：SDK 同时存在 EXPERIMENTAL_ 与非前缀两套，运行期分别绑定，
        // 调用时由调用方决定使用哪一套。
        PFN_DecodeGetAssertionRequest                        DecodeGetAssertion          = nullptr;
        PFN_DecodeGetAssertionRequest                        DecodeGetAssertion_NonExp   = nullptr;
        PFN_FreeDecodedGetAssertionRequest                   FreeDecodedGetAssertion        = nullptr;
        PFN_FreeDecodedGetAssertionRequest                   FreeDecodedGetAssertion_NonExp = nullptr;
        PFN_EncodeGetAssertionResponse                       EncodeGetAssertion          = nullptr;
        PFN_EncodeGetAssertionResponse                       EncodeGetAssertion_NonExp   = nullptr;

        PFN_DecodeMakeCredentialRequest                      DecodeMakeCredential        = nullptr;
        PFN_DecodeMakeCredentialRequest                      DecodeMakeCredential_NonExp = nullptr;
        PFN_FreeDecodedMakeCredentialRequest                 FreeDecodedMakeCredential   = nullptr;
        PFN_FreeDecodedMakeCredentialRequest                 FreeDecodedMakeCredential_NonExp = nullptr;
        PFN_EncodeMakeCredentialResponse                     EncodeMakeCredential        = nullptr;
        PFN_EncodeMakeCredentialResponse                     EncodeMakeCredential_NonExp = nullptr;

        bool LoadedAll() const
        {
            return GetAuthenticatorState && AddAuthenticator && FreeAddResponse
                && RemoveAuthenticator && AddCredentials && RemoveAllCredentials
                // 至少有一套 Decode/Encode 可用即可
                && ((DecodeGetAssertion && FreeDecodedGetAssertion && EncodeGetAssertion)
                    || (DecodeGetAssertion_NonExp && FreeDecodedGetAssertion_NonExp && EncodeGetAssertion_NonExp));
        }
    };

    // 加载 webauthn.dll 并解析全部需要的函数。可重复调用，线程安全（内部用一次性 init）。
    // 成功返回 true；失败时 missingOut（如非空）指出缺少的第一个符号名。
    bool EnsureLoaded(const Fns** out, const char** missingOut = nullptr);

    // 自定义的 IPluginAuthenticator IID。SDK 头文件声明但未在任一 .lib 中提供，
    // 我们直接按 IDL 定义值（d26bcf6f-b54c-43ff-9f06-d5bf148625f7）使用。
    inline constexpr IID kIID_IPluginAuthenticator =
        { 0xD26BCF6F, 0xB54C, 0x43FF, { 0x9F, 0x06, 0xD5, 0xBF, 0x14, 0x86, 0x25, 0xF7 } };
}
