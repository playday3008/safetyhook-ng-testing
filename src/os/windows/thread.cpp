#include "os/windows/thread.hpp"

#include <atomic>

#include <windows.h>

namespace shng::detail {
    namespace {
        using nt_query_information_thread_fn = LONG(NTAPI *)(HANDLE, ULONG, PVOID, ULONG, PULONG);

        /// THREADINFOCLASS ThreadIsTerminated: a ULONG, nonzero once termination has begun.
        constexpr ULONG k_thread_is_terminated = 20;

        constinit std::atomic<void *> g_query {nullptr};

        auto query_ptr() -> nt_query_information_thread_fn {
            void *p = g_query.load(std::memory_order_acquire);
            if (p == nullptr) {
                HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
                if (ntdll != nullptr) {
                    p = reinterpret_cast<void *>(GetProcAddress(ntdll, "NtQueryInformationThread"));
                    g_query.store(p, std::memory_order_release);
                }
            }
            return reinterpret_cast<nt_query_information_thread_fn>(p);
        }
    } // namespace

    auto thread_ended(HANDLE thread) -> bool {
        if (WaitForSingleObject(thread, 0) == WAIT_OBJECT_0) {
            return true;
        }
        const nt_query_information_thread_fn query      = query_ptr();
        ULONG                                terminated = 0;
        return query != nullptr &&
               query(thread, k_thread_is_terminated, &terminated, sizeof(terminated), nullptr) >=
                   0 &&
               terminated != 0;
    }
} // namespace shng::detail
