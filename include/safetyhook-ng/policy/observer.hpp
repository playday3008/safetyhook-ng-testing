#pragma once

#include <cstdint>

#include <concepts>
#include <span>

namespace shng {
    enum class patch_kind : std::uint8_t {
        inline_hook,
        mid_hook,
        vmt_slot,
        pointer_slot,
        import_slot,
        export_slot,
        call_site,
        breakpoint,
    };

    namespace observer {
        /// Receives the bytes before and after every patch, and the bytes restored on unpatch.
        /// Both run on the thread that enables or disables the hook, after the write, once the
        /// other threads are running again and the freeze lock is released, so an observer may
        /// allocate and take locks. on_unpatch reports only bytes actually written back: a
        /// pointer, IAT, GOT, EAT or call-site hook whose disable finds its slot or site
        /// replaced by something else leaves it alone and calls no on_unpatch, so an on_patch
        /// is not always followed by an on_unpatch for the same address.
        template<class O>
        concept observer_policy =
            requires(std::uintptr_t a, std::span<const std::uint8_t> b, patch_kind k) {
                { O::on_patch(a, b, b, k) } -> std::same_as<void>;
                { O::on_unpatch(a, b, k) } -> std::same_as<void>;
            };

        /// Ignores every patch. The default.
        struct none {
            static void on_patch(std::uintptr_t /*address*/,
                                 std::span<const std::uint8_t> /*original*/,
                                 std::span<const std::uint8_t> /*replacement*/,
                                 patch_kind /*kind*/) {}
            static void on_unpatch(std::uintptr_t /*address*/,
                                   std::span<const std::uint8_t> /*restored*/,
                                   patch_kind /*kind*/) {}
        };

        static_assert(observer_policy<none>);
    } // namespace observer
} // namespace shng
