#pragma once

#include <safetyhook-ng/config.hpp>

#if defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD)

#    include <cstddef>
#    include <cstdint>

#    include <array>
#    include <expected>
#    include <span>
#    include <string_view>
#    include <type_traits>
#    include <utility>

#    include <safetyhook-ng/error.hpp>
#    include <safetyhook-ng/options.hpp>
#    include <safetyhook-ng/pointer_hook.hpp>
#    include <safetyhook-ng/policy/default_policies.hpp>
#    include <safetyhook-ng/policy/observer.hpp>

namespace shng::elf {
    /// Most GOT slots one module can bind to a symbol for got_hook and find_got.
    inline constexpr std::size_t max_got_slots = 4;

    /// The GOT slots of one module that its dynamic relocations bind to one symbol.
    struct got_slots {
        /// The first `count` entries are the slots, in relocation-table order.
        std::array<void **, max_got_slots> slots {};
        /// True for a slot whose value at lookup is the bound target: one a GLOB_DAT
        /// relocation names, or any slot of a module bound at load (DT_BIND_NOW, DF_BIND_NOW
        /// or DF_1_NOW). Any other slot may still point at a lazy binding's PLT stub.
        std::array<bool, max_got_slots> resolved {};
        std::uint8_t                    count {};
        /// The symbol's NUL-terminated name in the module's dynamic string table.
        const char *name {};
    };

    /// Start of the lowest loaded segment, rounded down to a page, of the first loaded module
    /// whose path ends with `path_suffix` on a component boundary ("b.so" matches "/x/b.so"
    /// but not "/x/libb.so"), or of the main executable for nullptr. For a PIE or a shared
    /// object that is where its ELF header is mapped; find_got and got_hook take this or any
    /// other address in the module's loaded segments. Walks the loader's module list with
    /// dl_iterate_phdr, so it must not be called while threads are frozen. Fails with
    /// errc::invalid_argument for an empty suffix or if no loaded module matches.
    SHNG_API auto module_base(const char *path_suffix = nullptr)
        -> std::expected<std::uintptr_t, error>;

    /// Finds the GOT slots that the JUMP_SLOT and GLOB_DAT relocations of the module
    /// containing `module`, an address in one of its loaded segments such as the result of
    /// module_base, bind to `symbol`. Reads the module's PT_DYNAMIC and checks every table and
    /// slot it derives against the module's readable loaded segments; changes nothing. Fails
    /// with errc::invalid_argument for a null module or empty symbol, an address in no loaded
    /// module, a dynamic section or relocation table that is missing pieces or points outside
    /// the module, or a symbol no such relocation names, and with errc::not_enough_space if
    /// more than max_got_slots slots name it. The relocation types are R_X86_64_JUMP_SLOT and
    /// GLOB_DAT (RELA) on x64, R_386_JMP_SLOT and GLOB_DAT (REL) on x86,
    /// R_AARCH64_JUMP_SLOT and GLOB_DAT (RELA) on ARM64, and R_ARM_JUMP_SLOT and GLOB_DAT (REL)
    /// on ARM32. Data words that hold the symbol's address through an absolute relocation
    /// (R_ARM_ABS32 and the like: function pointer tables, an address plus an addend) are not
    /// GOT slots and are left alone.
    SHNG_API auto find_got(std::uintptr_t module, std::string_view symbol)
        -> std::expected<got_slots, error>;
} // namespace shng::elf

namespace shng::detail {
    /// What got_hook::original() calls. `values[i]` is the value of `found.slots[i]`. The
    /// first nonzero value that is resolved (see elf::got_slots::resolved) or lies outside the
    /// loaded segments of the module containing `module` is taken as is. Otherwise every
    /// value may be a lazy binding's PLT stub, which must not be called because it would
    /// resolve the symbol again and write the result over the hook, so `found.name` is looked
    /// up with dlsym(RTLD_DEFAULT), then with dlsym on the module's own handle, which also
    /// finds what a module loaded with RTLD_LOCAL imports from its dependencies. Fails with
    /// errc::invalid_argument if `module` is in no loaded module or neither lookup finds it.
    SHNG_API auto got_original(std::uintptr_t                  module,
                               const shng::elf::got_slots     &found,
                               std::span<const std::uintptr_t> values)
        -> std::expected<std::uintptr_t, error>;
} // namespace shng::detail

namespace shng {
    /// Redirects one module's calls to an imported function by rewriting the GOT slots that
    /// the dynamic linker binds to the symbol: every JUMP_SLOT and GLOB_DAT relocation of that
    /// module naming it, up to elf::max_got_slots. Only that module's calls are affected;
    /// other modules keep their own slots. `Sig` is a function type, with any calling
    /// convention.
    ///
    /// original() is the function the slots led to: a slot's value when it is already bound
    /// (a GLOB_DAT slot, any slot of a BIND_NOW module, or a value outside the module), else
    /// dlsym(RTLD_DEFAULT, symbol), else dlsym on the module's own handle. The fallback covers
    /// a lazily bound slot that still points at the module's PLT stub, which must not be
    /// called because resolving through it would overwrite the hook. With symbol versions or
    /// interposition, dlsym's answer can differ from the one the dynamic linker would have
    /// bound.
    ///
    /// Lifetime: move-only; destroying or resetting the hook disables it. The module must stay
    /// loaded while the hook is enabled. A thread that loaded the destination from a slot
    /// before a disable can still be running it afterwards, so keep the destination callable
    /// until such calls are done.
    ///
    /// Stacking: hooks on the same symbol of the same module must be reset or destroyed in
    /// reverse order of creation. Disabling writes a slot's original value back only if the
    /// slot still holds this hook's destination, so resetting an earlier hook first leaves the
    /// later one in place, but the later hook's reset then writes back the earlier hook's
    /// destination. A lazy slot that the dynamic linker binds while the hook is disabled no
    /// longer holds the value recorded at create, so a later enable fails.
    ///
    /// Threading: no thread is frozen. Each slot is written with a pointer-sized, aligned
    /// compare-exchange between P::memory::protect and P::memory::restore, under the
    /// process-wide freeze lock bounded by options::lock_timeout_ms, so a concurrent caller sees
    /// either the old or the new pointer and hooks on other slots of the page cannot undo each
    /// other's protection; with several slots, callers can see some
    /// patched and others not while enable or disable runs. A read-only GOT (full RELRO) is
    /// made writable for the write and has the same protection afterwards. A thread already
    /// inside the dynamic linker's lazy resolver for a slot can write the resolved address
    /// over a hook installed meanwhile; this is inherent to hooking a lazy GOT, so prefer
    /// BIND_NOW modules or hook before the symbol's first call. create walks the
    /// loader's module list and may call dlsym, so it must not run while threads are frozen.
    /// A hook object itself is not thread-safe.
    template<class Sig, policy_pack P = default_policies>
        requires std::is_function_v<Sig>
    class got_hook {
      public:
        using fn_type = Sig *;

        static_assert(sizeof(fn_type) == sizeof(std::uintptr_t));

        got_hook()                                     = default;
        got_hook(const got_hook &)                     = delete;
        auto operator=(const got_hook &) -> got_hook & = delete;
        got_hook(got_hook &&other) noexcept
            : slots_(std::move(other.slots_)),
              count_(std::exchange(other.count_, 0)),
              original_(std::exchange(other.original_, 0)) {}
        auto operator=(got_hook &&other) noexcept -> got_hook & {
            if (this != &other) {
                reset();
                slots_    = std::move(other.slots_);
                count_    = std::exchange(other.count_, 0);
                original_ = std::exchange(other.original_, 0);
            }
            return *this;
        }
        ~got_hook() { reset(); }

        /// Hooks `symbol` in the module containing `module` (see elf::find_got) so its slots
        /// hold `destination`. Unless `o.start_disabled`, every slot is then swapped, all or
        /// nothing: if one cannot be written, the ones already swapped are put back. Fails
        /// with errc::invalid_argument for a null destination, with elf::find_got's error,
        /// with errc::invalid_argument if original() cannot be resolved or is `destination`
        /// itself (calling original() from the destination would recurse forever), with
        /// errc::thread_freeze_failed if the freeze lock is not free within `o.lock_timeout_ms`,
        /// and with the memory policy's error if a slot's page cannot be made writable.
        [[nodiscard]] static auto create(std::uintptr_t   module,
                                         std::string_view symbol,
                                         fn_type          destination,
                                         const options &o = {}) -> std::expected<got_hook, error> {
            if (destination == nullptr) {
                return make_error(errc::invalid_argument);
            }
            const auto found = elf::find_got(module, symbol);
            if (!found) {
                return std::unexpected {found.error()};
            }
            options disabled        = o;
            disabled.start_disabled = true;

            got_hook                                       hook;
            std::array<std::uintptr_t, elf::max_got_slots> values {};
            for (std::size_t i = 0; i < found->count; ++i) {
                auto part = slot_hook::create(reinterpret_cast<std::uintptr_t>(found->slots.at(i)),
                                              reinterpret_cast<std::uintptr_t>(destination),
                                              disabled);
                if (!part) {
                    return std::unexpected {part.error()};
                }
                values.at(i)      = part->original();
                hook.slots_.at(i) = std::move(*part);
                hook.count_       = static_cast<std::uint8_t>(i + 1);
            }
            const auto original =
                detail::got_original(module, *found, std::span {values.data(), hook.count_});
            if (!original) {
                return std::unexpected {original.error()};
            }
            if (*original == reinterpret_cast<std::uintptr_t>(destination)) {
                return make_error(errc::invalid_argument, *original);
            }
            hook.original_ = *original;

            if (!o.start_disabled) {
                if (auto r = hook.enable(); !r) {
                    return std::unexpected {r.error()};
                }
            }
            return hook;
        }

        /// The function the slots led to before the hook; null for an empty hook.
        [[nodiscard]] auto original() const -> fn_type {
            return reinterpret_cast<fn_type>(original_);
        }
        [[nodiscard]] auto destination() const -> fn_type {
            return reinterpret_cast<fn_type>(slots_.front().destination());
        }
        /// Number of GOT slots this hook patches; 0 for an empty hook.
        [[nodiscard]] auto slot_count() const -> std::size_t { return count_; }
        /// Address of slot `i`, for `i` below slot_count().
        [[nodiscard]] auto slot(std::size_t i) const -> std::uintptr_t {
            return slots_.at(i).slot();
        }

        /// Swaps every slot that is not swapped yet, all or nothing. errc::already_enabled if
        /// all are, errc::invalid_argument for an empty hook or if a slot no longer holds the
        /// value recorded at create.
        [[nodiscard]] auto enable() -> std::expected<void, error> {
            if (count_ == 0) {
                return make_error(errc::invalid_argument);
            }
            std::array<bool, elf::max_got_slots> swapped {};
            bool                                 any = false;
            for (std::size_t i = 0; i < count_; ++i) {
                if (slots_.at(i).enabled()) {
                    continue;
                }
                if (auto r = slots_.at(i).enable(); !r) {
                    for (std::size_t j = i; j-- > 0;) {
                        if (swapped.at(j)) {
                            std::ignore = slots_.at(j).disable();
                        }
                    }
                    return std::unexpected {r.error()};
                }
                swapped.at(i) = true;
                any           = true;
            }
            if (!any) {
                return make_error(errc::already_enabled, slots_.front().slot());
            }
            return {};
        }

        /// Swaps each enabled slot back if it still holds the destination, leaving a slot that
        /// something else replaced alone, with no P::observer::on_unpatch for it. Every slot is
        /// tried; the first failure is returned.
        /// errc::not_enabled if no slot is swapped, errc::invalid_argument for an empty hook.
        [[nodiscard]] auto disable() -> std::expected<void, error> {
            if (count_ == 0) {
                return make_error(errc::invalid_argument);
            }
            if (!enabled()) {
                return make_error(errc::not_enabled, slots_.front().slot());
            }
            std::expected<void, error> result {};
            for (std::size_t i = count_; i-- > 0;) {
                if (!slots_.at(i).enabled()) {
                    continue;
                }
                if (auto r = slots_.at(i).disable(); !r && result) {
                    result = std::unexpected {r.error()};
                }
            }
            return result;
        }

        /// True if any slot holds the destination because of this hook.
        [[nodiscard]] auto enabled() const -> bool {
            for (std::size_t i = 0; i < count_; ++i) {
                if (slots_.at(i).enabled()) {
                    return true;
                }
            }
            return false;
        }

        /// Disables, leaving an empty hook. A slot whose page cannot be made writable keeps the
        /// destination.
        void reset() {
            for (std::size_t i = count_; i-- > 0;) {
                slots_.at(i).reset();
            }
            count_    = 0;
            original_ = 0;
        }

        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return count_ != 0; }

      private:
        using slot_hook = detail::basic_pointer_hook<P, patch_kind::import_slot>;

        std::array<slot_hook, elf::max_got_slots> slots_ {};
        std::uint8_t                              count_ {};
        std::uintptr_t                            original_ {};
    };
} // namespace shng

#endif
