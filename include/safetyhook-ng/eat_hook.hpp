#pragma once

#include <safetyhook-ng/config.hpp>

#ifdef SHNG_OS_WINDOWS

#    include <cstddef>
#    include <cstdint>
#    include <cstring>

#    include <array>
#    include <expected>
#    include <span>
#    include <string_view>
#    include <type_traits>
#    include <utility>

#    include <safetyhook-ng/detail/slot.hpp>
#    include <safetyhook-ng/error.hpp>
#    include <safetyhook-ng/iat_hook.hpp>
#    include <safetyhook-ng/options.hpp>
#    include <safetyhook-ng/os.hpp>
#    include <safetyhook-ng/policy/alloc.hpp>
#    include <safetyhook-ng/policy/default_policies.hpp>
#    include <safetyhook-ng/policy/memory.hpp>
#    include <safetyhook-ng/policy/observer.hpp>

namespace shng {
    namespace detail {
        /// The jump an export address table entry is pointed at, and the RVA that reaches it.
        struct export_thunk {
            std::array<std::uint8_t, 16> bytes {};
            std::size_t                  size {};
            /// `thunk.exec - module`, modulo 2^32 on x86.
            std::uint32_t rva {};
        };

        /// Bytes allocated for an export thunk.
        inline constexpr std::size_t export_thunk_alloc = 16;

        /// Where an export thunk may be allocated so its RVA fits in 32 bits: [module,
        /// module + 4 GiB) on x64. On x86 an RVA is added modulo 2^32, so anywhere works.
        inline auto export_thunk_range([[maybe_unused]] std::uintptr_t module)
            -> alloc::near_range {
#    ifdef SHNG_ARCH_X64
            constexpr std::uintptr_t span = 0xFFFF'FFFFU;
            const std::uintptr_t     hi = module > ~std::uintptr_t {0} - span ? ~std::uintptr_t {0}
                                                                              : module + span;
            return {.lo = module, .hi = hi};
#    else
            return alloc::anywhere;
#    endif
        }

        /// Encodes a jump from `thunk` to `destination` and the RVA from `module` that reaches
        /// it. Fails with errc::invalid_argument for a null module or destination, with
        /// errc::ip_relative_out_of_range if the thunk's RVA would be 0 or not fit in 32 bits,
        /// and with errc::not_enough_space if `thunk` is smaller than the jump. Writes nothing.
        SHNG_API auto plan_export_thunk(std::uintptr_t           module,
                                        const alloc::allocation &thunk,
                                        std::uintptr_t           destination)
            -> std::expected<export_thunk, error>;

        /// Reads the export address table entry at `entry`, which need not be 4-byte aligned
        /// since lld-link can lay the table out unaligned: an acquire load if it is aligned, a
        /// plain copy otherwise. Fails with errc::invalid_argument for a null entry or one that
        /// is not mapped and readable.
        SHNG_API auto export_entry_load(std::uintptr_t entry)
            -> std::expected<std::uint32_t, error>;

        /// slot_cas32 for an export address table entry that need not be 4-byte aligned. An
        /// unaligned entry is swapped with a locked compare-exchange, which x86 and x64 perform
        /// atomically at any alignment.
        SHNG_API auto export_entry_cas(std::uintptr_t entry,
                                       std::uint32_t  expected,
                                       std::uint32_t  desired,
                                       const slot_io &io) -> std::expected<bool, error>;

        /// Signature-independent part of eat_hook.
        template<policy_pack P>
        class basic_eat_hook {
          public:
            basic_eat_hook()                                           = default;
            basic_eat_hook(const basic_eat_hook &)                     = delete;
            auto operator=(const basic_eat_hook &) -> basic_eat_hook & = delete;
            basic_eat_hook(basic_eat_hook &&other) noexcept : s_(std::exchange(other.s_, {})) {}
            auto operator=(basic_eat_hook &&other) noexcept -> basic_eat_hook & {
                if (this != &other) {
                    reset();
                    s_ = std::exchange(other.s_, {});
                }
                return *this;
            }
            ~basic_eat_hook() { reset(); }

            /// Finds the export, allocates and writes the thunk, then enables unless
            /// `o.start_disabled`; see eat_hook::create.
            [[nodiscard]] static auto create(std::uintptr_t   module,
                                             std::string_view symbol,
                                             std::uintptr_t   destination,
                                             const options   &o)
                -> std::expected<basic_eat_hook, error> {
                if (module == 0 || destination == 0) {
                    return make_error(errc::invalid_argument, module);
                }
                const auto entry = ::shng::pe::find_export_rva(module, symbol);
                if (!entry) {
                    return std::unexpected {entry.error()};
                }
                const auto slot     = reinterpret_cast<std::uintptr_t>(*entry);
                const auto original = export_entry_load(slot);
                if (!original) {
                    return std::unexpected {original.error()};
                }
                const auto mem =
                    P::alloc::allocate(export_thunk_alloc, export_thunk_range(module), o);
                if (!mem) {
                    return std::unexpected {mem.error()};
                }
                const auto plan = plan_export_thunk(module, *mem, destination);
                if (!plan) {
                    P::alloc::free(*mem);
                    return std::unexpected {plan.error()};
                }
                std::memcpy(reinterpret_cast<void *>(mem->write), plan->bytes.data(), plan->size);
                os::flush_icache(mem->exec, plan->size);

                basic_eat_hook hook;
                hook.s_ = state {.module      = module,
                                 .slot        = slot,
                                 .old_rva     = *original,
                                 .new_rva     = plan->rva,
                                 .destination = destination,
                                 .thunk       = *mem,
                                 .enabled     = false,
                                 .thunk_held  = false};
                // On failure the hook is destroyed unpatched, which frees the thunk.
                if (!o.start_disabled) {
                    if (auto r = hook.enable(); !r) {
                        return std::unexpected {r.error()};
                    }
                }
                return hook;
            }

            [[nodiscard]] auto slot() const -> std::uintptr_t { return s_.slot; }
            [[nodiscard]] auto original() const -> std::uintptr_t {
                return s_.slot == 0 ? 0 : s_.module + s_.old_rva;
            }
            [[nodiscard]] auto thunk() const -> std::uintptr_t { return s_.thunk.exec; }
            [[nodiscard]] auto destination() const -> std::uintptr_t { return s_.destination; }
            [[nodiscard]] auto enabled() const -> bool { return s_.enabled; }
            explicit           operator bool() const { return s_.slot != 0; }

            [[nodiscard]] auto enable() -> std::expected<void, error> {
                if (s_.slot == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (s_.enabled) {
                    return make_error(errc::already_enabled, s_.slot);
                }
                const auto swapped = exchange(s_.old_rva, s_.new_rva);
                if (!swapped) {
                    return std::unexpected {swapped.error()};
                }
                if (!*swapped) {
                    return make_error(errc::invalid_argument, s_.slot);
                }
                s_.enabled = true;
                P::observer::on_patch(s_.slot,
                                      bytes(s_.old_rva),
                                      bytes(s_.new_rva),
                                      patch_kind::export_slot);
                return {};
            }

            [[nodiscard]] auto disable() -> std::expected<void, error> {
                if (s_.slot == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (!s_.enabled) {
                    return make_error(errc::not_enabled, s_.slot);
                }
                const auto swapped = exchange(s_.new_rva, s_.old_rva);
                if (!swapped) {
                    return std::unexpected {swapped.error()};
                }
                s_.enabled = false;
                if (*swapped) {
                    P::observer::on_unpatch(s_.slot, bytes(s_.old_rva), patch_kind::export_slot);
                } else {
                    // Whatever replaced the entry may have resolved, and may still call, the
                    // thunk.
                    s_.thunk_held = true;
                }
                return {};
            }

            void reset() {
                if (s_.slot == 0) {
                    return;
                }
                // An entry that cannot be put back still points at the thunk, so it leaks.
                if ((!s_.enabled || disable()) && !s_.thunk_held) {
                    P::alloc::free(s_.thunk);
                }
                s_ = {};
            }

          private:
            struct state {
                std::uintptr_t    module {};
                std::uintptr_t    slot {};
                std::uint32_t     old_rva {};
                std::uint32_t     new_rva {};
                std::uintptr_t    destination {};
                alloc::allocation thunk {};
                bool              enabled {};
                bool              thunk_held {};
            };

            static auto bytes(const std::uint32_t &rva) -> std::span<const std::uint8_t> {
                return {reinterpret_cast<const std::uint8_t *>(&rva), sizeof(rva)};
            }

            [[nodiscard]] auto exchange(std::uint32_t from, std::uint32_t to) const
                -> std::expected<bool, error> {
                if constexpr (requires { P::memory::prepare(); }) {
                    P::memory::prepare();
                }
                auto protect = [](std::uintptr_t address,
                                  std::size_t    size,
                                  os::access prot) -> std::expected<memory::restore_token, error> {
                    return P::memory::protect(address, size, prot);
                };
                auto restore = [](const memory::restore_token &token) -> void {
                    P::memory::restore(token);
                };
                return export_entry_cas(s_.slot,
                                        from,
                                        to,
                                        slot_io {.protect = protect, .restore = restore});
            }

            state s_ {};
        };
    } // namespace detail

    /// Hooks a module's export so that later lookups of it, through GetProcAddress or the
    /// loader binding a module loaded afterwards, resolve to a function with the same
    /// signature. The export address table entry is pointed at a small jump thunk to the
    /// destination, allocated with P::alloc within 4 GiB above the module so its RVA fits in
    /// 32 bits. Addresses resolved before the hook, including other modules' IAT slots, are
    /// unaffected. `Sig` is a function type, with a calling convention where the export has
    /// one. original() is the export's address before the hook, so the destination can call
    /// it. Forwarded exports are rejected. Windows only.
    ///
    /// Lifetime: move-only; destroying or resetting the hook disables it, then frees the thunk.
    /// Addresses resolved while the hook was enabled point at the thunk and are dangling after
    /// reset, so resolve the export again. If the entry cannot be written back, or something
    /// else replaced it since, the thunk is leaked instead, since it may still be reached. The
    /// module must stay loaded while the hook is enabled.
    ///
    /// Stacking: hooks created on one export must be reset or destroyed in reverse order of
    /// creation. Disabling writes the old RVA back only if the entry still holds this hook's
    /// RVA, so an entry something else replaced since is left alone.
    ///
    /// Threading: no thread is frozen. The entry is written with a 32-bit compare-exchange
    /// (std::atomic_ref when the entry is aligned, a locked cmpxchg when lld-link left it
    /// unaligned) between P::memory::protect and P::memory::restore, so a concurrent
    /// lookup sees either the old or the new RVA, and the page's protection is the same
    /// afterwards as before. The observer sees patch_kind::export_slot with the old and new
    /// RVA bytes. A hook object itself is not thread-safe.
    template<class Sig, policy_pack P = default_policies>
        requires std::is_function_v<Sig>
    class eat_hook {
      public:
        using fn_type = Sig *;

        static_assert(sizeof(fn_type) == sizeof(std::uintptr_t));

        /// Hooks `module`'s export named `symbol`. Unless `o.start_disabled`, the hook is then
        /// enabled. Fails with errc::invalid_argument for a null module or destination, an
        /// invalid image, a missing or forwarded export; with the allocator's error if no thunk
        /// fits within 4 GiB above the module; and with the memory policy's error if the export
        /// table's page cannot be made writable. A failed create leaves the entry unchanged and
        /// nothing allocated.
        [[nodiscard]] static auto create(std::uintptr_t   module,
                                         std::string_view symbol,
                                         fn_type          destination,
                                         const options &o = {}) -> std::expected<eat_hook, error> {
            auto hook =
                detail::basic_eat_hook<P>::create(module,
                                                  symbol,
                                                  reinterpret_cast<std::uintptr_t>(destination),
                                                  o);
            if (!hook) {
                return std::unexpected {hook.error()};
            }
            eat_hook out;
            out.hook_ = std::move(*hook);
            return out;
        }

        /// The module base plus the RVA the entry held at create, called directly; null for an
        /// empty hook.
        [[nodiscard]] auto original() const -> fn_type {
            return reinterpret_cast<fn_type>(hook_.original());
        }
        /// Address of the export address table entry; 0 for an empty hook.
        [[nodiscard]] auto slot() const -> std::uintptr_t { return hook_.slot(); }
        /// Address of the thunk lookups resolve to while enabled; 0 for an empty hook.
        [[nodiscard]] auto thunk() const -> std::uintptr_t { return hook_.thunk(); }
        [[nodiscard]] auto destination() const -> fn_type {
            return reinterpret_cast<fn_type>(hook_.destination());
        }
        /// Points the entry at the thunk. errc::already_enabled if the hook is enabled,
        /// errc::invalid_argument if the entry no longer holds the old RVA.
        [[nodiscard]] auto enable() -> std::expected<void, error> { return hook_.enable(); }
        /// Puts the old RVA back if the entry still holds the thunk's; otherwise leaves it
        /// alone and still succeeds. The thunk is kept for a later enable. errc::not_enabled if
        /// the hook is not enabled.
        [[nodiscard]] auto disable() -> std::expected<void, error> { return hook_.disable(); }
        [[nodiscard]] auto enabled() const -> bool { return hook_.enabled(); }
        /// Disables, then frees the thunk unless it may still be reached, leaving an empty hook.
        void reset() { hook_.reset(); }
        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return static_cast<bool>(hook_); }

      private:
        detail::basic_eat_hook<P> hook_;
    };
} // namespace shng

#endif
