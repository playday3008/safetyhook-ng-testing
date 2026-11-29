#include <cstring>

#include <atomic>

#include <windows.h>

#include <safetyhook-ng/policy/memory.hpp>

namespace shng::memory {
    namespace {
        using nt_status = LONG;

        using nt_protect_fn = nt_status(NTAPI *)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
        using nt_write_fn   = nt_status(NTAPI *)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);

        constinit std::atomic<void *> g_nt_protect {nullptr};
        constinit std::atomic<void *> g_nt_write {nullptr};
        constinit std::atomic<HANDLE> g_self {nullptr};

        auto resolve(std::atomic<void *> &slot, const char *name) -> void * {
            void *p = slot.load(std::memory_order_acquire);
            if (p != nullptr) {
                return p;
            }
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            if (ntdll == nullptr) {
                return nullptr;
            }
            p = reinterpret_cast<void *>(GetProcAddress(ntdll, name));
            if (p != nullptr) {
                slot.store(p, std::memory_order_release);
            }
            return p;
        }

        auto nt_protect_ptr() -> nt_protect_fn {
            return reinterpret_cast<nt_protect_fn>(resolve(g_nt_protect, "NtProtectVirtualMemory"));
        }

        auto nt_write_ptr() -> nt_write_fn {
            return reinterpret_cast<nt_write_fn>(resolve(g_nt_write, "NtWriteVirtualMemory"));
        }

        // A real handle to this process, opened once and kept until exit. A hook on
        // NtProtectVirtualMemory (VMProtect's, for one) may deny calls made through the
        // pseudo-handle while forwarding those made through a real one. Falls back to the
        // pseudo-handle if the process cannot be opened.
        auto self_handle() -> HANDLE {
            HANDLE h = g_self.load(std::memory_order_acquire);
            if (h != nullptr) {
                return h;
            }
            h = OpenProcess(PROCESS_VM_OPERATION, FALSE, GetCurrentProcessId());
            if (h == nullptr) {
                return GetCurrentProcess();
            }
            HANDLE expected = nullptr;
            if (!g_self.compare_exchange_strong(expected, h, std::memory_order_acq_rel)) {
                CloseHandle(h);
                return expected;
            }
            return h;
        }

        void prepare_impl() {
            os::info();
            nt_protect_ptr();
            nt_write_ptr();
            self_handle();
        }

        enum class backend : std::uint8_t { virt, nt, nt_then_virt };

        auto to_native(os::access prot) -> DWORD {
            using os::access;
            const bool x = os::has(prot, access::execute);
            const bool w = os::has(prot, access::write);
            const bool r = os::has(prot, access::read);
            if (x) {
                if (w) {
                    return PAGE_EXECUTE_READWRITE;
                }
                return r ? PAGE_EXECUTE_READ : PAGE_EXECUTE;
            }
            if (w) {
                return PAGE_READWRITE;
            }
            return r ? PAGE_READONLY : PAGE_NOACCESS;
        }

        auto from_native(DWORD native) -> os::access {
            using os::access;
            if ((native & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
                return access::none;
            }
            switch (native & 0xFFU) {
                case PAGE_READONLY:
                    return access::read;
                case PAGE_READWRITE:
                case PAGE_WRITECOPY:
                    return access::read | access::write;
                case PAGE_EXECUTE:
                    return access::execute;
                case PAGE_EXECUTE_READ:
                    return access::read | access::execute;
                case PAGE_EXECUTE_READWRITE:
                case PAGE_EXECUTE_WRITECOPY:
                    return access::read | access::write | access::execute;
                default:
                    return access::none;
            }
        }

        struct change_result {
            bool          ok;
            std::uint32_t os_code;
            DWORD         old;
        };

        auto change_virtual(std::uintptr_t address, std::size_t size, DWORD native)
            -> change_result {
            DWORD old = 0;
            if (VirtualProtect(reinterpret_cast<void *>(address), size, native, &old) == 0) {
                return {.ok = false, .os_code = GetLastError(), .old = 0};
            }
            return {.ok = true, .os_code = 0, .old = old};
        }

        auto change_nt(std::uintptr_t address, std::size_t size, DWORD native) -> change_result {
            const auto fn = nt_protect_ptr();
            if (fn == nullptr) {
                return {.ok = false, .os_code = 0, .old = 0};
            }
            auto      *base   = reinterpret_cast<void *>(address);
            SIZE_T     len    = size;
            ULONG      old    = 0;
            const auto status = fn(self_handle(), &base, &len, native, &old);
            if (status < 0) {
                return {.ok = false, .os_code = static_cast<std::uint32_t>(status), .old = 0};
            }
            return {.ok = true, .os_code = 0, .old = old};
        }

        auto change(backend be, std::uintptr_t address, std::size_t size, DWORD native)
            -> change_result {
            switch (be) {
                case backend::virt:
                    return change_virtual(address, size, native);
                case backend::nt:
                    return change_nt(address, size, native);
                case backend::nt_then_virt:
                    break;
            }
            const auto r = change_nt(address, size, native);
            return r.ok ? r : change_virtual(address, size, native);
        }

        void restore_impl(backend be, const restore_token &token) {
            for (std::size_t i = token.count; i-- > 0;) {
                // Index bounded by the loop or capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                const auto &e = token.entries[i];
                change(be, e.base, e.size, e.native);
            }
        }

        /// Gives [address, address + size) protection `prot`, or, if `add_write`, each region
        /// in it its current protection plus write, so a non-executable page stays so.
        auto protect_impl(backend        be,
                          std::uintptr_t address,
                          std::size_t    size,
                          os::access     prot,
                          bool           add_write = false) -> std::expected<restore_token, error> {
            if (size == 0) {
                return make_error(errc::invalid_argument, address);
            }
            const auto end = address + size;

            restore_token token;
            for (auto cur = address; cur < end;) {
                MEMORY_BASIC_INFORMATION mbi {};
                if (VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) == 0) {
                    const auto code = GetLastError();
                    restore_impl(be, token);
                    return make_error(errc::failed_to_query, cur, code);
                }
                if (mbi.State == MEM_FREE || token.count == token.entries.size()) {
                    restore_impl(be, token);
                    return make_error(errc::failed_to_protect, cur);
                }
                const auto region_end =
                    reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
                const auto chunk_end = region_end < end ? region_end : end;
                const auto chunk     = chunk_end - cur;

                const auto native = add_write
                                        ? to_native(from_native(mbi.Protect) | os::access::write)
                                        : to_native(prot);
                const auto r      = change(be, cur, chunk, native);
                if (!r.ok) {
                    restore_impl(be, token);
                    return make_error(errc::failed_to_protect, cur, r.os_code);
                }
                // Index bounded by the loop or capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                token.entries[token.count++] = {.base = cur, .size = chunk, .native = r.old};
                cur                          = chunk_end;
            }
            return token;
        }

        enum class writer : std::uint8_t { copy, process, nt };

        auto write_impl(backend                       be,
                        writer                        w,
                        std::uintptr_t                address,
                        std::span<const std::uint8_t> bytes) -> std::expected<void, error> {
            if (bytes.empty()) {
                return {};
            }
            auto *dst = reinterpret_cast<void *>(address);
            // Never adds execute: a page a thread policy made non-executable must stay so while
            // it is written.
            auto tok = protect_impl(be, address, bytes.size(), os::access::write, true);
            if (!tok) {
                return std::unexpected<error> {tok.error()};
            }

            std::uint32_t fail = 0;
            bool          ok   = true;
            SIZE_T        done = 0;
            switch (w) {
                case writer::copy:
                    std::memcpy(dst, bytes.data(), bytes.size());
                    done = bytes.size();
                    break;
                case writer::process: {
                    ok = WriteProcessMemory(GetCurrentProcess(),
                                            dst,
                                            bytes.data(),
                                            bytes.size(),
                                            &done) != 0 &&
                         done == bytes.size();
                    if (!ok) {
                        fail = GetLastError();
                    }
                    break;
                }
                case writer::nt: {
                    const auto fn = nt_write_ptr();
                    if (fn == nullptr) {
                        ok = false;
                        break;
                    }
                    const auto status = fn(GetCurrentProcess(),
                                           dst,
                                           // NtWriteVirtualMemory takes a non-const buffer but only
                                           // reads it.
                                           // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
                                           const_cast<std::uint8_t *>(bytes.data()),
                                           bytes.size(),
                                           &done);
                    ok                = status >= 0 && done == bytes.size();
                    if (!ok) {
                        fail = static_cast<std::uint32_t>(status);
                    }
                    break;
                }
            }

            restore_impl(be, *tok);
            if (done != 0) {
                os::flush_icache(address, done);
            }
            if (!ok) {
                return make_error(errc::failed_to_write, address, fail);
            }
            return {};
        }
    } // namespace

    auto win_virtual::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return protect_impl(backend::virt, address, size, prot);
    }

    void win_virtual::restore(const restore_token &token) {
        restore_impl(backend::virt, token);
    }

    auto win_virtual::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return write_impl(backend::virt, writer::copy, address, bytes);
    }

    void win_nt::prepare() {
        prepare_impl();
    }

    auto win_nt::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return protect_impl(backend::nt, address, size, prot);
    }

    void win_nt::restore(const restore_token &token) {
        restore_impl(backend::nt, token);
    }

    auto win_nt::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return write_impl(backend::nt, writer::copy, address, bytes);
    }

    void win_nt_fallback::prepare() {
        prepare_impl();
    }

    auto win_nt_fallback::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return protect_impl(backend::nt_then_virt, address, size, prot);
    }

    void win_nt_fallback::restore(const restore_token &token) {
        restore_impl(backend::nt_then_virt, token);
    }

    auto win_nt_fallback::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return write_impl(backend::nt_then_virt, writer::copy, address, bytes);
    }

    void win_write_process_memory::prepare() {
        prepare_impl();
    }

    auto
        win_write_process_memory::protect(std::uintptr_t address, std::size_t size, os::access prot)
            -> std::expected<restore_token, error> {
        return protect_impl(backend::nt_then_virt, address, size, prot);
    }

    void win_write_process_memory::restore(const restore_token &token) {
        restore_impl(backend::nt_then_virt, token);
    }

    auto
        win_write_process_memory::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
            -> std::expected<void, error> {
        return write_impl(backend::nt_then_virt, writer::process, address, bytes);
    }

    void win_nt_write::prepare() {
        prepare_impl();
    }

    auto win_nt_write::protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<restore_token, error> {
        return protect_impl(backend::nt_then_virt, address, size, prot);
    }

    void win_nt_write::restore(const restore_token &token) {
        restore_impl(backend::nt_then_virt, token);
    }

    auto win_nt_write::write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        return write_impl(backend::nt_then_virt, writer::nt, address, bytes);
    }
} // namespace shng::memory
