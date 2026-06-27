#include "WebAuthnDynamic.h"

#include <mutex>

namespace bwpk::dynapi
{
    namespace
    {
        std::once_flag g_once;
        Fns g_fns;
        bool g_ok = false;
        const char* g_missing = nullptr;

        template <typename T>
        bool Bind(T& dst, HMODULE m, const char* name)
        {
            dst = reinterpret_cast<T>(GetProcAddress(m, name));
            return dst != nullptr;
        }

        template <typename T>
        void BindOpt(T& dst, HMODULE m, const char* name)
        {
            dst = reinterpret_cast<T>(GetProcAddress(m, name));
        }
    }

    bool EnsureLoaded(const Fns** out, const char** missingOut)
    {
        std::call_once(g_once, [] {
            HMODULE m = LoadLibraryW(L"webauthn.dll");
            if (!m) { g_missing = "webauthn.dll"; return; }

#define BIND(field, name) \
            if (!Bind(g_fns.field, m, name)) { g_missing = name; return; }

            BIND(GetAuthenticatorState,    "WebAuthNPluginGetAuthenticatorState");
            BIND(AddAuthenticator,         "WebAuthNPluginAddAuthenticator");
            BIND(FreeAddResponse,          "WebAuthNPluginFreeAddAuthenticatorResponse");
            BIND(RemoveAuthenticator,      "WebAuthNPluginRemoveAuthenticator");
            BIND(AddCredentials,           "WebAuthNPluginAuthenticatorAddCredentials");
            BIND(RemoveAllCredentials,     "WebAuthNPluginAuthenticatorRemoveAllCredentials");

            // 两套 Decode/Encode 都尝试绑定，调用方按 LoadedAll() 判断可用性
            BindOpt(g_fns.DecodeGetAssertion,        m, "EXPERIMENTAL_WebAuthNDecodeGetAssertionRequest");
            BindOpt(g_fns.FreeDecodedGetAssertion,   m, "EXPERIMENTAL_WebAuthNFreeDecodedGetAssertionRequest");
            BindOpt(g_fns.EncodeGetAssertion,        m, "EXPERIMENTAL_WebAuthNEncodeGetAssertionResponse");
            BindOpt(g_fns.DecodeGetAssertion_NonExp, m, "WebAuthNDecodeGetAssertionRequest");
            BindOpt(g_fns.FreeDecodedGetAssertion_NonExp, m, "WebAuthNFreeDecodedGetAssertionRequest");
            BindOpt(g_fns.EncodeGetAssertion_NonExp, m, "WebAuthNEncodeGetAssertionResponse");

            BindOpt(g_fns.DecodeMakeCredential,        m, "EXPERIMENTAL_WebAuthNDecodeMakeCredentialRequest");
            BindOpt(g_fns.FreeDecodedMakeCredential,   m, "EXPERIMENTAL_WebAuthNFreeDecodedMakeCredentialRequest");
            BindOpt(g_fns.EncodeMakeCredential,        m, "EXPERIMENTAL_WebAuthNEncodeMakeCredentialResponse");
            BindOpt(g_fns.DecodeMakeCredential_NonExp, m, "WebAuthNDecodeMakeCredentialRequest");
            BindOpt(g_fns.FreeDecodedMakeCredential_NonExp, m, "WebAuthNFreeDecodedMakeCredentialRequest");
            BindOpt(g_fns.EncodeMakeCredential_NonExp, m, "WebAuthNEncodeMakeCredentialResponse");

            if (!(g_fns.DecodeGetAssertion && g_fns.FreeDecodedGetAssertion && g_fns.EncodeGetAssertion)
                && !(g_fns.DecodeGetAssertion_NonExp && g_fns.FreeDecodedGetAssertion_NonExp && g_fns.EncodeGetAssertion_NonExp))
            {
                g_missing = "WebAuthN(De|En)code*GetAssertion*";
                return;
            }

#undef BIND
            g_ok = g_fns.LoadedAll();
            });

        if (!g_ok)
        {
            if (out) *out = nullptr;
            if (missingOut) *missingOut = g_missing ? g_missing : "(unknown)";
            return false;
        }
        if (out) *out = &g_fns;
        return true;
    }
}
