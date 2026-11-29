#pragma once

#include <cstddef>
#include <cstdint>

#include <atomic>
#include <expected>
#include <span>
#include <tuple>
#include <utility>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/slot.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/memory.hpp>

namespace shng {
    namespace detail {
        /// Signature-independent part of pointer_hook. `Kind` is what the observer is told the
        /// patch belongs to.
        template<policy_pack P, patch_kind Kind = patch_kind::pointer_slot>
        class basic_pointer_hook {
          public:
            basic_pointer_hook()                                               = default;
            basic_pointer_hook(const basic_pointer_hook &)                     = delete;
            auto operator=(const basic_pointer_hook &) -> basic_pointer_hook & = delete;
            basic_pointer_hook(basic_pointer_hook &&other) noexcept
                : s_(std::exchange(other.s_, {})) {}
            auto operator=(basic_pointer_hook &&other) noexcept -> basic_pointer_hook & {
                if (this != &other) {
                    reset();
                    s_ = std::exchange(other.s_, {});
                }
                return *this;
            }
            ~basic_pointer_hook() { reset(); }

            /// Records the word at `slot` as the original, then enables unless
            /// `o.start_disabled`; see pointer_hook::create.
            [[nodiscard]] static auto
                create(std::uintptr_t slot, std::uintptr_t destination, const options &o)
                    -> std::expected<basic_pointer_hook, error> {
                if (slot == 0 || destination == 0 ||
                    slot % std::atomic_ref<std::uintptr_t>::required_alignment != 0) {
                    return make_error(errc::invalid_argument, slot);
                }
                const auto original = slot_load(slot, sizeof(std::uintptr_t));
                if (!original) {
                    return std::unexpected {original.error()};
                }
                basic_pointer_hook hook;
                hook.s_ = state {.slot        = slot,
                                 .original    = *original,
                                 .destination = destination,
                                 .enabled     = false,
                                 .opts        = o};
                if (!o.start_disabled) {
                    if (auto r = hook.enable(); !r) {
                        return std::unexpected {r.error()};
                    }
                }
                return hook;
            }

            [[nodiscard]] auto slot() const -> std::uintptr_t { return s_.slot; }
            [[nodiscard]] auto original() const -> std::uintptr_t { return s_.original; }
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
                const auto swapped = exchange(s_.original, s_.destination);
                if (!swapped) {
                    return std::unexpected {swapped.error()};
                }
                if (!*swapped) {
                    return make_error(errc::invalid_argument, s_.slot);
                }
                s_.enabled = true;
                P::observer::on_patch(s_.slot, bytes(s_.original), bytes(s_.destination), Kind);
                return {};
            }

            [[nodiscard]] auto disable() -> std::expected<void, error> {
                if (s_.slot == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (!s_.enabled) {
                    return make_error(errc::not_enabled, s_.slot);
                }
                const auto swapped = exchange(s_.destination, s_.original);
                if (!swapped) {
                    return std::unexpected {swapped.error()};
                }
                s_.enabled = false;
                if (*swapped) {
                    P::observer::on_unpatch(s_.slot, bytes(s_.original), Kind);
                }
                return {};
            }

            void reset() {
                if (s_.slot == 0) {
                    return;
                }
                // Nothing is allocated, so a slot that cannot be written back is just left as is.
                if (s_.enabled) {
                    std::ignore = disable();
                }
                s_ = {};
            }

          private:
            struct state {
                std::uintptr_t slot {};
                std::uintptr_t original {};
                std::uintptr_t destination {};
                bool           enabled {};
                options        opts {};
            };

            static auto bytes(const std::uintptr_t &word) -> std::span<const std::uint8_t> {
                return {reinterpret_cast<const std::uint8_t *>(&word), sizeof(word)};
            }

            [[nodiscard]] auto exchange(std::uintptr_t from, std::uintptr_t to) const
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
                return slot_cas(s_.slot,
                                from,
                                to,
                                slot_io {.protect         = protect,
                                         .restore         = restore,
                                         .lock_timeout_ms = s_.opts.lock_timeout_ms});
            }

            state s_ {};
        };

        /// Typed interface shared by every pointer_hook specialization. `Derived` is the
        /// specialization, `Sig` its function type with any calling convention.
        template<class Derived, class Sig, policy_pack P>
        class typed_pointer_hook {
          public:
            using fn_type = Sig *;

            static_assert(sizeof(fn_type) == sizeof(std::uintptr_t));

            /// Hooks the function pointer at `slot` so it holds `destination`, recording the
            /// value it held as original(). Unless `o.start_disabled`, the hook is then enabled.
            /// Fails with errc::invalid_argument for a null slot or destination, a slot not
            /// aligned to a pointer or one that is not mapped and readable, with
            /// errc::thread_freeze_failed if the freeze lock is not free within
            /// `o.lock_timeout_ms`, and with the memory policy's error if the slot's page cannot
            /// be made writable. enable, disable and reset wait for the lock the same way.
            [[nodiscard]] static auto
                create(fn_type *slot, fn_type destination, const options &o = {})
                    -> std::expected<Derived, error> {
                return create_at(reinterpret_cast<std::uintptr_t>(slot), destination, o);
            }

            /// Same as the typed overload, for a slot known only by address.
            [[nodiscard]] static auto create(void *slot, fn_type destination, const options &o = {})
                -> std::expected<Derived, error> {
                return create_at(reinterpret_cast<std::uintptr_t>(slot), destination, o);
            }

            /// The value the slot held at create; null for an empty hook.
            [[nodiscard]] auto original() const -> fn_type {
                return reinterpret_cast<fn_type>(hook_.original());
            }
            /// Address of the hooked slot; 0 for an empty hook.
            [[nodiscard]] auto slot() const -> std::uintptr_t { return hook_.slot(); }
            [[nodiscard]] auto destination() const -> fn_type {
                return reinterpret_cast<fn_type>(hook_.destination());
            }
            /// Swaps original() for the destination. errc::already_enabled if the hook is
            /// enabled, errc::invalid_argument if the slot no longer holds original().
            [[nodiscard]] auto enable() -> std::expected<void, error> { return hook_.enable(); }
            /// Swaps the destination back for original() if the slot still holds it; if
            /// something else replaced the slot since, leaves it alone and still succeeds.
            /// errc::not_enabled if the hook is not enabled.
            [[nodiscard]] auto disable() -> std::expected<void, error> { return hook_.disable(); }
            [[nodiscard]] auto enabled() const -> bool { return hook_.enabled(); }
            /// Disables, leaving an empty hook. If the slot's page cannot be made writable the
            /// slot keeps the destination.
            void reset() { hook_.reset(); }
            /// True unless the hook is empty (default-constructed, moved from or reset).
            explicit operator bool() const { return static_cast<bool>(hook_); }

          private:
            friend Derived;
            typed_pointer_hook() = default;

            static auto create_at(std::uintptr_t slot, fn_type destination, const options &o)
                -> std::expected<Derived, error> {
                auto hook =
                    basic_pointer_hook<P>::create(slot,
                                                  reinterpret_cast<std::uintptr_t>(destination),
                                                  o);
                if (!hook) {
                    return std::unexpected {hook.error()};
                }
                Derived out;
                static_cast<typed_pointer_hook &>(out).hook_ = std::move(*hook);
                return out;
            }

            basic_pointer_hook<P> hook_;
        };
    } // namespace detail

    /// Redirects a function pointer stored in memory, such as a global callback, an entry of a
    /// callback table or an import slot, by swapping the pointer for another with the same
    /// signature. `Sig` is a function type `R(A...)`; on x86 it may carry a calling convention,
    /// as for inline_hook. original() is the pointer the slot held, so the destination can
    /// call through it.
    ///
    /// Lifetime: move-only; destroying or resetting the hook disables it. The slot must stay
    /// mapped while the hook is enabled. A thread that loaded the destination from the slot
    /// before a disable can still be running it afterwards, so keep the destination callable
    /// until such calls are done.
    ///
    /// Stacking: hooks created on one slot must be reset or destroyed in reverse order of
    /// creation. Disabling writes original() back only if the slot still holds this hook's
    /// destination, so resetting an earlier hook first leaves the later one in place, but the
    /// later hook's reset then writes back the earlier hook's destination.
    ///
    /// Threading: no thread is frozen. The slot is written with a pointer-sized, aligned
    /// compare-exchange between P::memory::protect and P::memory::restore, so a concurrent
    /// reader sees either the old or the new pointer. The protect, exchange and restore run
    /// under the process-wide freeze lock, bounded by options::lock_timeout_ms, so hooks on
    /// other slots of the same page, and frozen code writes to it, cannot interleave with them;
    /// the page's protection is the same afterwards as before. A hook object itself is not
    /// thread-safe.
    template<class Sig, policy_pack Policies = default_policies>
    class pointer_hook;

// One specialization per calling convention keyword, as for inline_hook.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define SHNG_DETAIL_POINTER_HOOK(CC)             \
    template<class R, class... A, policy_pack P> \
    class pointer_hook<R CC(A...), P>            \
        : public detail::typed_pointer_hook<pointer_hook<R CC(A...), P>, R CC(A...), P> {};

    SHNG_DETAIL_POINTER_HOOK()
#ifdef SHNG_ARCH_X86
#    ifdef _MSC_VER
    SHNG_DETAIL_POINTER_HOOK(__stdcall)
    SHNG_DETAIL_POINTER_HOOK(__fastcall)
    SHNG_DETAIL_POINTER_HOOK(__vectorcall)
// MSVC and GCC accept thiscall only on member functions.
#        ifdef __clang__
    SHNG_DETAIL_POINTER_HOOK(__thiscall)
#        endif
#    else
    SHNG_DETAIL_POINTER_HOOK(__attribute__((stdcall)))
    SHNG_DETAIL_POINTER_HOOK(__attribute__((fastcall)))
#        ifdef __clang__
    SHNG_DETAIL_POINTER_HOOK(__attribute__((thiscall)))
    SHNG_DETAIL_POINTER_HOOK(__attribute__((vectorcall)))
#        endif
#    endif
#endif

#undef SHNG_DETAIL_POINTER_HOOK
} // namespace shng
