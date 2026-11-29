#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <expected>
#include <span>
#include <sys/mman.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/memory.hpp>

#include "os/posix/regions.hpp"

namespace shng::detail::mprotect_core {
    /// Changes protection; returns 0 or an errno value.
    using mprotect_fn = int (*)(std::uintptr_t, std::size_t, int);

    /// Protection bits beyond PROT_READ, PROT_WRITE and PROT_EXEC that a page run keeps through
    /// protect_with and restore_with, because mprotect without them clears them and the mapping
    /// walk does not report them, and the end of the run of pages that share them.
    struct kept_prot {
        int            bits;
        std::uintptr_t end;
    };

    /// The kept_prot of the mapping at `address`, whose protection is `prot`. Defined once per
    /// OS: on AArch64 Linux, executable pages with the BTI guard keep PROT_BTI.
    auto kept_prot_at(std::uintptr_t address, os::access prot) -> std::expected<kept_prot, error>;

    template<mprotect_fn Mprotect>
    void restore_with(const memory::restore_token &token) {
        for (std::uint8_t i = 0; i < token.count; ++i) {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const auto &e = token.entries[i];
            Mprotect(e.base, e.size, static_cast<int>(e.native));
        }
    }

    /// Records each run of the range with its protection, then applies `prot` run by run. A run
    /// is split where its kept_prot changes, and keeps those bits under `prot` too.
    template<mprotect_fn Mprotect>
    auto protect_with(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<memory::restore_token, error> {
        constexpr int rwx   = PROT_READ | PROT_WRITE | PROT_EXEC;
        const auto    page  = os::info().page_size;
        const auto    start = address & ~(page - 1);
        const auto    end   = (address + size + page - 1) & ~(page - 1);

        memory::restore_token token {};
        for (auto cur = start; cur < end;) {
            auto r = regions::find(cur);
            if (!r) {
                return std::unexpected(r.error());
            }
            if (r->free) {
                return make_error(errc::failed_to_protect, cur, ENOMEM);
            }
            if (token.count == token.entries.size()) {
                return make_error(errc::failed_to_protect, cur);
            }
            const auto kept = kept_prot_at(cur, r->prot);
            if (!kept) {
                return std::unexpected(kept.error());
            }
            const auto run_end = std::min({r->base + r->size, end, kept->end});
            const int  native  = to_prot(r->prot) | kept->bits;
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            token.entries[token.count++] = {
                .base   = cur,
                .size   = run_end - cur,
                .native = static_cast<std::uint32_t>(native),
            };
            cur = run_end;
        }

        const int to = to_prot(prot);
        for (std::uint8_t i = 0; i < token.count; ++i) {
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            const auto &e = token.entries[i];
            if (const int err = Mprotect(e.base, e.size, to | (static_cast<int>(e.native) & ~rwx));
                err != 0) {
                // mprotect can fail partway, after earlier runs changed: put every run back.
                restore_with<Mprotect>(token);
                return make_error(errc::failed_to_protect, e.base, static_cast<std::uint32_t>(err));
            }
        }
        return token;
    }

    template<mprotect_fn Mprotect>
    auto write_with(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        if (bytes.empty()) {
            return {};
        }
        auto token =
            protect_with<Mprotect>(address,
                                   bytes.size(),
                                   os::access::read | os::access::write | os::access::execute);
        if (!token) {
            return std::unexpected(token.error());
        }
        std::memcpy(reinterpret_cast<void *>(address), bytes.data(), bytes.size());
        restore_with<Mprotect>(*token);
        os::flush_icache(address, bytes.size());
        return {};
    }
} // namespace shng::detail::mprotect_core
