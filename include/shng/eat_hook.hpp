#pragma once

#include <shng/config.hpp>

#ifdef SHNG_OS_WINDOWS

#    include <cstddef>
#    include <cstdint>
#    include <cstring>

#    include <array>
#    include <atomic>
#    include <expected>
#    include <span>
#    include <string_view>
#    include <tuple>
#    include <type_traits>
#    include <utility>

#    include <shng/detail/slot.hpp>
#    include <shng/error.hpp>
#    include <shng/iat_hook.hpp>
#    include <shng/options.hpp>
#    include <shng/os.hpp>
#    include <shng/policy/alloc.hpp>
#    include <shng/policy/default_policies.hpp>
#    include <shng/policy/memory.hpp>
#    include <shng/policy/observer.hpp>

namespace shng {
    namespace detail {
        /// Bytes allocated for an export thunk.
        inline constexpr std::size_t export_thunk_alloc = 16;
        /// Offset of the pointer-sized jump target inside the thunk; aligned because thunks
        /// are.
        inline constexpr std::size_t export_thunk_target = 8;

        /// The thunk an export address table entry is pointed at, and the RVA that reaches it.
        /// x64: `FF 25 02 00 00 00` (jmp [rip+2]), `CC CC`, then the u64 target at +8. x86:
        /// `FF 25 <thunk + 8>` (jmp [abs32]), `CC CC`, then the u32 target at +8. ARM64:
        /// `LDR x16, #8; BR x16`, then the u64 target at +8; x16 is clobbered on the way into the
        /// destination, as by a linker veneer. The target is a separate aligned word, so the
        /// thunk can be retargeted with one atomic store while other threads run it; on ARM64
        /// the LDR reads it as data, so no instruction-cache flush is needed for that store.
        struct export_thunk {
            std::array<std::uint8_t, export_thunk_alloc> bytes {};
            /// `thunk.exec - module`, modulo 2^32 on x86.
            std::uint32_t rva {};
        };

        /// Where an export thunk may be allocated so its RVA fits in 32 bits: [module,
        /// module + 4 GiB) on x64 and ARM64. On x86 an RVA is added modulo 2^32, so anywhere
        /// works.
        inline auto export_thunk_range([[maybe_unused]] std::uintptr_t module)
            -> alloc::near_range {
#    if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64)
            constexpr std::uintptr_t span = 0xFFFF'FFFFU;
            const std::uintptr_t     hi = module > ~std::uintptr_t {0} - span ? ~std::uintptr_t {0}
                                                                              : module + span;
            return {.lo = module, .hi = hi};
#    elifdef SHNG_ARCH_X86
            return alloc::anywhere;
#    else
#        error "safetyhook-ng: no export thunk range for this architecture"
#    endif
        }

        /// Encodes the thunk at `thunk`, jumping to `destination`, and the RVA from `module`
        /// that reaches it. Fails with errc::invalid_argument for a null module or destination,
        /// a module without a valid export directory, or a thunk whose exec or write address is
        /// not pointer-aligned; with errc::ip_relative_out_of_range if the RVA would be 0, would
        /// not fit in 32 bits, or would fall inside the export directory (where it would read
        /// as a forwarder); and with errc::not_enough_space if `thunk` is smaller than
        /// export_thunk_alloc. Writes nothing.
        SHNG_API auto plan_export_thunk(std::uintptr_t           module,
                                        const alloc::allocation &thunk,
                                        std::uintptr_t           destination)
            -> std::expected<export_thunk, error>;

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
                const auto original = slot_load(slot, sizeof(std::uint32_t));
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
                std::memcpy(reinterpret_cast<void *>(mem->write),
                            plan->bytes.data(),
                            plan->bytes.size());
                os::flush_icache(mem->exec, plan->bytes.size());

                basic_eat_hook hook;
                hook.s_ = state {.module      = module,
                                 .slot        = slot,
                                 .old_rva     = static_cast<std::uint32_t>(*original),
                                 .new_rva     = plan->rva,
                                 .destination = destination,
                                 .thunk       = *mem,
                                 .enabled     = false,
                                 .published   = false,
                                 .opts        = o};
                // On failure the hook is destroyed never published, which frees the thunk.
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
                retarget(s_.destination);
                s_.enabled   = true;
                s_.published = true;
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
                // Addresses resolved while enabled, and a later hook chained to this one, keep
                // reaching the thunk; they now pass straight through to the original.
                retarget(original());
                if (*swapped) {
                    P::observer::on_unpatch(s_.slot, bytes(s_.old_rva), patch_kind::export_slot);
                }
                return {};
            }

            void reset() {
                if (s_.slot == 0) {
                    return;
                }
                if (s_.enabled) {
                    std::ignore = disable();
                }
                if (s_.published) {
                    // Even if the entry could not be written back, the thunk now forwards to
                    // the original. It may still be reached, so it is never freed.
                    retarget(original());
                } else {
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
                /// The entry has held the thunk's RVA at least once.
                bool    published {};
                options opts {};
            };

            static auto bytes(const std::uint32_t &rva) -> std::span<const std::uint8_t> {
                return {reinterpret_cast<const std::uint8_t *>(&rva), sizeof(rva)};
            }

            /// Points the thunk's jump at `to`; plan_export_thunk checked the word is aligned.
            void retarget(std::uintptr_t to) const {
                std::atomic_ref<std::uintptr_t> {
                    *reinterpret_cast<std::uintptr_t *>(s_.thunk.write + export_thunk_target)}
                    .store(to, std::memory_order_release);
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
                return slot_cas32(s_.slot,
                                  from,
                                  to,
                                  slot_io {.protect           = protect,
                                           .restore           = restore,
                                           .lock_timeout_ms   = s_.opts.lock_timeout_ms,
                                           .freeze_timeout_ms = s_.opts.freeze_timeout_ms});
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
    /// Lifetime: move-only; destroying or resetting the hook disables it. Addresses resolved
    /// while the hook was enabled (GetProcAddress results, IAT slots of modules loaded
    /// meanwhile) point at the thunk, so once the hook has been enabled its 16-byte thunk is
    /// never freed: disabling or resetting retargets it to original(), and such callers keep
    /// working. A thunk that was never published (a failed create, or start_disabled without
    /// an enable) is freed on reset. The module must stay loaded while the hook is enabled,
    /// and the destination callable until calls already in it are done.
    ///
    /// Stacking: hooks created on one export must be reset or destroyed in reverse order of
    /// creation. Disabling writes the old RVA back only if the entry still holds this hook's
    /// RVA, so an entry something else replaced since is left alone.
    ///
    /// Threading: no thread is frozen, except below. The entry is written with slot_cas32
    /// between P::memory::protect and P::memory::restore, under the process-wide freeze lock
    /// bounded by options::lock_timeout_ms, so a concurrent lookup sees either the old or the
    /// new RVA, and the page's protection is the same afterwards as before even while other
    /// hooks write to the same page. lld-link can leave the table unaligned: x86 and x64 swap
    /// such an entry atomically, and Windows ARM64, which cannot, writes it with every other
    /// thread suspended for at most options::freeze_timeout_ms, failing with
    /// errc::thread_freeze_failed if they cannot be. The thunk's target is swapped with
    /// one aligned atomic store, so a thread running the thunk jumps to either the old or the
    /// new target. The observer sees patch_kind::export_slot with the old and new
    /// RVA bytes. A hook object itself is not thread-safe.
    template<class Sig, policy_pack P = default_policies>
        requires std::is_function_v<Sig>
    class eat_hook {
      public:
        using fn_type = Sig *;

        static_assert(sizeof(fn_type) == sizeof(std::uintptr_t));

        /// Hooks the export named `symbol` of the module whose image base is `module`. Unless
        /// `o.start_disabled`, the hook is then enabled. Fails with errc::invalid_argument for a
        /// null module or destination, an invalid image, a missing or forwarded export; with the
        /// allocator's error if no thunk fits within 4 GiB above the module; with
        /// errc::thread_freeze_failed if the freeze lock is not free within `o.lock_timeout_ms`, or
        /// on Windows ARM64 if the threads cannot be suspended to write a misaligned entry;
        /// and with the memory policy's error if the export table's page cannot be made writable. A
        /// failed create leaves the entry unchanged and nothing allocated.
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
        /// Points the entry at the thunk and the thunk at the destination. errc::already_enabled if
        /// the hook is enabled, errc::invalid_argument if the entry no longer holds the old RVA.
        [[nodiscard]] auto enable() -> std::expected<void, error> { return hook_.enable(); }
        /// Puts the old RVA back if the entry still holds the thunk's; otherwise leaves it
        /// alone, calls no P::observer::on_unpatch, and still succeeds. Either way the thunk then
        /// jumps to original(), until a later enable points it back at the destination.
        /// errc::not_enabled if the hook is not enabled.
        [[nodiscard]] auto disable() -> std::expected<void, error> { return hook_.disable(); }
        [[nodiscard]] auto enabled() const -> bool { return hook_.enabled(); }
        /// Disables, leaving an empty hook. A thunk that was ever published stays allocated and
        /// jumps to original(); one that never was is freed.
        void reset() { hook_.reset(); }
        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return static_cast<bool>(hook_); }

      private:
        detail::basic_eat_hook<P> hook_;
    };
} // namespace shng

#endif
