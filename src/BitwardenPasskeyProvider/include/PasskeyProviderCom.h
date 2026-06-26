#pragma once
//
// COM 类 (IPluginAuthenticator) 与 Class Factory
//
// 实现 MakeCredential / GetAssertion / CancelOperation / GetLockStatus 四个方法。
//
#include <windows.h>
#include <unknwn.h>
#include <pluginauthenticator.h>

#include <atomic>
#include <vector>

#include "BitwardenPasskey.h"

namespace bwpk
{
    class PasskeyProviderImpl : public IPluginAuthenticator
    {
    public:
        PasskeyProviderImpl();
        virtual ~PasskeyProviderImpl();

        // IUnknown
        HRESULT __stdcall QueryInterface(REFIID riid, void** ppv) override;
        ULONG   __stdcall AddRef() override;
        ULONG   __stdcall Release() override;

        // IPluginAuthenticator
        HRESULT __stdcall MakeCredential(PCWEBAUTHN_PLUGIN_OPERATION_REQUEST req,
                                         PWEBAUTHN_PLUGIN_OPERATION_RESPONSE resp) override;
        HRESULT __stdcall GetAssertion(PCWEBAUTHN_PLUGIN_OPERATION_REQUEST req,
                                       PWEBAUTHN_PLUGIN_OPERATION_RESPONSE resp) override;
        HRESULT __stdcall CancelOperation(PCWEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST req) override;
        HRESULT __stdcall GetLockStatus(PLUGIN_LOCK_STATUS* status) override;

    private:
        std::atomic<LONG> m_ref{ 1 };
        std::atomic<bool> m_cancelled{ false };
    };

    class PasskeyProviderFactory : public IClassFactory
    {
    public:
        PasskeyProviderFactory() = default;

        // IUnknown
        HRESULT __stdcall QueryInterface(REFIID riid, void** ppv) override;
        ULONG   __stdcall AddRef() override;
        ULONG   __stdcall Release() override;

        // IClassFactory
        HRESULT __stdcall CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override;
        HRESULT __stdcall LockServer(BOOL lock) override;

    private:
        std::atomic<LONG> m_ref{ 1 };
    };
}
