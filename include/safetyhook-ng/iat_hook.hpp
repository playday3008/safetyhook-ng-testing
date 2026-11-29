#pragma once

#include <safetyhook-ng/config.hpp>

#ifdef SHNG_OS_WINDOWS

#    include <cstdint>

#    include <expected>
#    include <string_view>
#    include <type_traits>
#    include <utility>

#    include <safetyhook-ng/error.hpp>
#    include <safetyhook-ng/options.hpp>
#    include <safetyhook-ng/pointer_hook.hpp>
#    include <safetyhook-ng/policy/default_policies.hpp>
#    include <safetyhook-ng/policy/observer.hpp>

/// Lookups in PE images mapped by the Windows loader. Every RVA read is bounds-checked against
/// the image's SizeOfImage and checked to be readable, so a malformed image or an address that
/// is not an image gives errc::invalid_argument rather than a fault.
namespace shng::pe {
    /// Base address of the loaded module `module_name` (as for GetModuleHandleA), or of the
    /// main executable for nullptr. The module's reference count is not changed. find_import,
    /// find_export_rva, iat_hook and eat_hook take exactly this base; any other address in the
    /// module is not a valid image and fails with errc::invalid_argument. Fails with
    /// errc::invalid_argument, carrying GetLastError, if no such module is loaded.
    SHNG_API auto module_base(const char *module_name = nullptr)
        -> std::expected<std::uintptr_t, error>;

    /// The IAT slot through which `module`, an image base as module_base returns, calls
    /// `dll!symbol`, imported by name. `dll` is compared case-insensitively with the import
    /// descriptor's name, extension included ("kernel32.dll"), and must be that name exactly:
    /// no API set or forwarder is resolved, so an executable that imports through an API set
    /// has descriptors named for it ("api-ms-win-core-synch-l1-2-0.dll"), which
    /// "kernel32.dll" does not match. `symbol` is compared exactly. Names are read through the
    /// OriginalFirstThunk array, so a descriptor without one is skipped. Delay-load imports
    /// are not searched; the BOUND_IMPORT directory is ignored, but a bound import is still
    /// found through the import directory like any other. Fails with errc::invalid_argument if
    /// `module` is not a valid image or has no such import.
    SHNG_API auto find_import(std::uintptr_t module, std::string_view dll, std::string_view symbol)
        -> std::expected<void **, error>;

    /// Same as the by-name overload, for an import by ordinal. An import by name is not
    /// matched, even if the exporting module gives that name this ordinal.
    SHNG_API auto find_import(std::uintptr_t module, std::string_view dll, std::uint16_t ordinal)
        -> std::expected<void **, error>;

    /// The export address table entry (an RVA from `module`, an image base as module_base
    /// returns) for the export named `symbol`.
    /// lld-link can lay the table out unaligned, so the pointer may not be 4-byte aligned:
    /// read it with std::memcpy or detail::slot_load, not by dereferencing. Fails with
    /// errc::invalid_argument if `module` is not a valid image, has no such export, or the export
    /// is forwarded to another module.
    SHNG_API auto find_export_rva(std::uintptr_t module, std::string_view symbol)
        -> std::expected<std::uint32_t *, error>;
} // namespace shng::pe

namespace shng {
    /// Redirects one module's import of `dll!symbol` by swapping its IAT slot for a function
    /// with the same signature. Only calls the module makes through that slot are redirected;
    /// other modules, and pointers already loaded from the slot, are unaffected. `Sig` is a
    /// function type, with a calling convention where the import has one (`WINAPI` for most
    /// Win32 APIs on x86). original() is the address the slot held, normally the resolved
    /// export, so the destination can call it. Windows only.
    ///
    /// Lifetime: move-only; destroying or resetting the hook disables it. The module must stay
    /// loaded while the hook is enabled. A thread that loaded the destination from the slot
    /// before a disable can still be running it afterwards, so keep the destination callable
    /// until such calls are done.
    ///
    /// Stacking: hooks created on one import must be reset or destroyed in reverse order of
    /// creation. Disabling writes original() back only if the slot still holds this hook's
    /// destination, so a slot something else replaced since is left alone.
    ///
    /// Threading: no thread is frozen. The slot is written with a pointer-sized, aligned
    /// compare-exchange between P::memory::protect and P::memory::restore, under the
    /// process-wide freeze lock bounded by options::lock_timeout_ms, so a concurrent caller sees
    /// either the old or the new pointer, and the IAT page's protection is the same afterwards
    /// as before even while other hooks write to the same page. The observer sees
    /// patch_kind::import_slot. A hook object itself is not thread-safe.
    template<class Sig, policy_pack P = default_policies>
        requires std::is_function_v<Sig>
    class iat_hook {
      public:
        using fn_type = Sig *;

        static_assert(sizeof(fn_type) == sizeof(std::uintptr_t));

        /// Hooks `module`'s import of `dll!symbol` by name; see pe::find_import for how the
        /// import is matched (`dll` is the import descriptor's exact name, so an API set
        /// import is not found under "kernel32.dll"). Unless `o.start_disabled`, the hook is then
        /// enabled. Fails with errc::invalid_argument for a null destination, an invalid image or a
        /// missing import, with errc::thread_freeze_failed if the freeze lock is not free within
        /// `o.lock_timeout_ms`, and with the memory policy's error if the IAT page cannot be made
        /// writable. A failed create leaves the slot unchanged.
        [[nodiscard]] static auto create(std::uintptr_t   module,
                                         std::string_view dll,
                                         std::string_view symbol,
                                         fn_type          destination,
                                         const options &o = {}) -> std::expected<iat_hook, error> {
            return from_slot(pe::find_import(module, dll, symbol), destination, o);
        }

        /// Same as the by-name overload, for an import by ordinal.
        [[nodiscard]] static auto create(std::uintptr_t   module,
                                         std::string_view dll,
                                         std::uint16_t    ordinal,
                                         fn_type          destination,
                                         const options &o = {}) -> std::expected<iat_hook, error> {
            return from_slot(pe::find_import(module, dll, ordinal), destination, o);
        }

        /// The value the IAT slot held at create; null for an empty hook.
        [[nodiscard]] auto original() const -> fn_type {
            return reinterpret_cast<fn_type>(hook_.original());
        }
        /// Address of the IAT slot; 0 for an empty hook.
        [[nodiscard]] auto slot() const -> std::uintptr_t { return hook_.slot(); }
        [[nodiscard]] auto destination() const -> fn_type {
            return reinterpret_cast<fn_type>(hook_.destination());
        }
        /// Swaps original() for the destination. errc::already_enabled if the hook is enabled,
        /// errc::invalid_argument if the slot no longer holds original().
        [[nodiscard]] auto enable() -> std::expected<void, error> { return hook_.enable(); }
        /// Swaps the destination back for original() if the slot still holds it; if something
        /// else replaced the slot since, leaves it alone, calls no P::observer::on_unpatch, and
        /// still succeeds. errc::not_enabled if the hook is not enabled.
        [[nodiscard]] auto disable() -> std::expected<void, error> { return hook_.disable(); }
        [[nodiscard]] auto enabled() const -> bool { return hook_.enabled(); }
        /// Disables, leaving an empty hook. If the IAT page cannot be made writable the slot
        /// keeps the destination.
        void reset() { hook_.reset(); }
        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return static_cast<bool>(hook_); }

      private:
        static auto
            from_slot(std::expected<void **, error> slot, fn_type destination, const options &o)
                -> std::expected<iat_hook, error> {
            if (!slot) {
                return std::unexpected {slot.error()};
            }
            auto hook = detail::basic_pointer_hook<P, patch_kind::import_slot>::create(
                reinterpret_cast<std::uintptr_t>(*slot),
                reinterpret_cast<std::uintptr_t>(destination),
                o);
            if (!hook) {
                return std::unexpected {hook.error()};
            }
            iat_hook out;
            out.hook_ = std::move(*hook);
            return out;
        }

        detail::basic_pointer_hook<P, patch_kind::import_slot> hook_;
    };
} // namespace shng

#endif
