#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <windows.h>

#include <safetyhook-ng/config.hpp>

/// The calling thread's id and last error, read and written in its thread environment
/// block. The breakpoint handler uses these instead of GetCurrentThreadId, GetLastError and
/// SetLastError: those are exports a breakpoint hook can be put on, and the handler would
/// take that hook's trap inside itself, without end.
///
/// The TEB is found as NtCurrentTeb() does (the Windows SDK's winnt.h: x64 gs:[0x30], the
/// NT_TIB Self field; x86 fs:[0x18], PcTeb; ARM64 x18, which holds it). ARM64 has the 64-bit
/// TEB layout, so the x64 offsets apply. The field offsets are those of Wine's
/// include/winternl.h, struct _TEB, whose comments give them for win32/win64:
/// ClientId (CLIENT_ID: UniqueProcess, then UniqueThread) at 0x20/0x40, so UniqueThread at
/// 0x24/0x48, and LastErrorValue at 0x34/0x68. The SDK's um/winternl.h agrees as far as it
/// goes: ProcessEnvironmentBlock follows Reserved1[12], at 0x30/0x60, and in Wine's layout
/// LastErrorValue is the field right after it.
namespace shng::detail::teb {
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64)
    inline constexpr std::size_t k_unique_thread = 0x48;
    inline constexpr std::size_t k_last_error    = 0x68;
#elifdef SHNG_ARCH_X86
    inline constexpr std::size_t k_unique_thread = 0x24;
    inline constexpr std::size_t k_last_error    = 0x34;
#endif

    inline auto field(std::size_t offset) -> std::uint8_t * {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        return reinterpret_cast<std::uint8_t *>(NtCurrentTeb()) + offset;
    }

    /// GetCurrentThreadId().
    inline auto thread_id() -> std::uint32_t {
        std::uintptr_t id = 0;
        std::memcpy(&id, field(k_unique_thread), sizeof(id));
        return static_cast<std::uint32_t>(id);
    }

    /// GetLastError().
    inline auto last_error() -> DWORD {
        DWORD error = 0;
        std::memcpy(&error, field(k_last_error), sizeof(error));
        return error;
    }

    /// SetLastError(error).
    inline void set_last_error(DWORD error) {
        std::memcpy(field(k_last_error), &error, sizeof(error));
    }
} // namespace shng::detail::teb
