#pragma once

#include <safetyhook-ng/config.hpp>

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)

#    include <cstddef>
#    include <cstdint>
#    include <cstring>

#    include <array>
#    include <expected>
#    include <span>
#    include <utility>

#    include <safetyhook-ng/detail/insn.hpp>
#    include <safetyhook-ng/error.hpp>
#    include <safetyhook-ng/options.hpp>
#    include <safetyhook-ng/os.hpp>
#    include <safetyhook-ng/policy/alloc.hpp>
#    include <safetyhook-ng/policy/default_policies.hpp>
#    include <safetyhook-ng/policy/threads.hpp>

namespace shng {
    namespace detail {
        /// Everything needed to enable and disable one call-site hook.
        struct call_site_plan {
            /// Address of the `call rel32` or `jmp rel32`.
            std::uintptr_t site {};
            /// Address of its 4 displacement bytes.
            std::uintptr_t disp_address {};
            std::uint32_t  old_disp {};
            std::uint32_t  new_disp {};
            /// Branch target before the hook.
            std::uintptr_t old_target {};
            /// True if `new_disp` targets the thunk rather than the destination.
            bool                         needs_thunk {};
            std::array<std::uint8_t, 16> thunk {};
            std::size_t                  thunk_size {};
        };

        /// Thunk allocations stay this far from the site, so a rel32 from the end of the
        /// branch reaches every byte of them.
        inline constexpr std::uintptr_t call_site_reach = (std::uintptr_t {1} << 31) - 16;

        /// Decodes the instruction at `site`. Fails with errc::invalid_argument for a null
        /// site, one that is not mapped and readable, or an instruction other than a `call` or
        /// `jmp` with a 4-byte relative displacement (so `jmp rel8` is rejected), and with the
        /// decoder's error if the bytes do not decode.
        SHNG_API auto analyze_call_site(std::uintptr_t site) -> std::expected<decode::insn, error>;

        /// Computes the displacement that sends the branch `i` to `destination`. If the
        /// destination is out of rel32 reach (x64 only), the displacement targets `thunk`, which
        /// must be within reach and at least 14 bytes, and the plan carries the absolute jump to
        /// write there. Fails with errc::invalid_argument for a null destination or an
        /// instruction analyze_call_site would reject, with errc::ip_relative_out_of_range if a
        /// thunk is needed and `thunk` is null or out of reach, and with errc::not_enough_space if
        /// it is too small. Reads and writes nothing.
        SHNG_API auto plan_call_site(const decode::insn      &i,
                                     std::uintptr_t           destination,
                                     const alloc::allocation *thunk)
            -> std::expected<call_site_plan, error>;

        /// Signature-independent part of call_site_hook.
        template<policy_pack P>
        class basic_call_site_hook {
          public:
            basic_call_site_hook()                                                 = default;
            basic_call_site_hook(const basic_call_site_hook &)                     = delete;
            auto operator=(const basic_call_site_hook &) -> basic_call_site_hook & = delete;
            basic_call_site_hook(basic_call_site_hook &&other) noexcept
                : s_(std::exchange(other.s_, {})) {}
            auto operator=(basic_call_site_hook &&other) noexcept -> basic_call_site_hook & {
                if (this != &other) {
                    reset();
                    s_ = std::exchange(other.s_, {});
                }
                return *this;
            }
            ~basic_call_site_hook() { reset(); }

            /// Analyzes, allocates a thunk only if the destination is out of reach, plans, then
            /// enables unless `o.start_disabled`; see call_site_hook::create.
            [[nodiscard]] static auto
                create(std::uintptr_t site, std::uintptr_t destination, const options &o)
                    -> std::expected<basic_call_site_hook, error> {
                if (site == 0 || destination == 0) {
                    return make_error(errc::invalid_argument, site);
                }
                const auto i = analyze_call_site(site);
                if (!i) {
                    return std::unexpected {i.error()};
                }
                alloc::allocation thunk {};
                if (out_of_reach(i->address + i->length, destination)) {
                    const auto mem =
                        P::alloc::allocate(std::tuple_size_v<decltype(call_site_plan::thunk)>,
                                           alloc::range_around(site, site, call_site_reach),
                                           o);
                    if (!mem) {
                        return std::unexpected {mem.error()};
                    }
                    thunk = *mem;
                }
                const auto plan =
                    plan_call_site(*i, destination, thunk.exec != 0 ? &thunk : nullptr);
                if (!plan) {
                    if (thunk.exec != 0) {
                        P::alloc::free(thunk);
                    }
                    return std::unexpected {plan.error()};
                }
                if (plan->needs_thunk) {
                    std::memcpy(reinterpret_cast<void *>(thunk.write),
                                plan->thunk.data(),
                                plan->thunk_size);
                    os::flush_icache(thunk.exec, plan->thunk_size);
                }

                basic_call_site_hook hook;
                hook.s_ = state {.site         = site,
                                 .disp_address = plan->disp_address,
                                 .old_disp     = plan->old_disp,
                                 .new_disp     = plan->new_disp,
                                 .old_target   = plan->old_target,
                                 .destination  = destination,
                                 .thunk        = thunk,
                                 .enabled      = false,
                                 .published    = false,
                                 .opts         = o};
                // On failure the hook is destroyed never published, which frees the thunk.
                if (!o.start_disabled) {
                    if (auto r = hook.enable(); !r) {
                        return std::unexpected {r.error()};
                    }
                }
                return hook;
            }

            [[nodiscard]] auto site() const -> std::uintptr_t { return s_.site; }
            [[nodiscard]] auto original() const -> std::uintptr_t { return s_.old_target; }
            [[nodiscard]] auto destination() const -> std::uintptr_t { return s_.destination; }
            [[nodiscard]] auto enabled() const -> bool { return s_.enabled; }
            explicit           operator bool() const { return s_.site != 0; }

            [[nodiscard]] auto enable() -> std::expected<void, error> {
                if (s_.site == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (s_.enabled) {
                    return make_error(errc::already_enabled, s_.site);
                }
                // No instruction moves, so the site maps to itself. Trap policies pick the pages
                // to trap from the maps, so this puts the site's page under the freeze.
                const threads::ip_map same {.from = s_.site, .to = s_.site};
                const auto            wrote = write_frozen({&same, 1}, s_.old_disp, s_.new_disp);
                if (!wrote) {
                    return std::unexpected {wrote.error()};
                }
                if (!*wrote) {
                    return make_error(errc::invalid_argument, s_.site);
                }
                s_.enabled   = true;
                s_.published = true;
                P::observer::on_patch(s_.disp_address,
                                      bytes(s_.old_disp),
                                      bytes(s_.new_disp),
                                      patch_kind::call_site);
                return {};
            }

            [[nodiscard]] auto disable() -> std::expected<void, error> {
                if (s_.site == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (!s_.enabled) {
                    return make_error(errc::not_enabled, s_.site);
                }
                // The site maps to itself, as on enable. A thread stopped on the thunk has
                // already taken the branch, so it continues at the old target as if the hook
                // were never there.
                const std::array<threads::ip_map, 2> maps {
                    threads::ip_map {.from = s_.site, .to = s_.site},
                    threads::ip_map {.from = s_.thunk.exec, .to = s_.old_target}};
                const std::size_t count = s_.thunk.exec != 0 ? 2 : 1;
                const auto        wrote =
                    write_frozen(std::span {maps}.first(count), s_.new_disp, s_.old_disp);
                if (!wrote) {
                    return std::unexpected {wrote.error()};
                }
                s_.enabled = false;
                if (*wrote) {
                    P::observer::on_unpatch(s_.disp_address,
                                            bytes(s_.old_disp),
                                            patch_kind::call_site);
                }
                return {};
            }

            void reset() {
                if (s_.site == 0) {
                    return;
                }
                if (s_.enabled) {
                    std::ignore = disable();
                }
                // Once the site has branched to the thunk, a later hook may have recorded it as
                // its original, so only a thunk that was never published is freed.
                if (s_.thunk.exec != 0 && !s_.published) {
                    P::alloc::free(s_.thunk);
                }
                s_ = {};
            }

          private:
            struct state {
                std::uintptr_t    site {};
                std::uintptr_t    disp_address {};
                std::uint32_t     old_disp {};
                std::uint32_t     new_disp {};
                std::uintptr_t    old_target {};
                std::uintptr_t    destination {};
                alloc::allocation thunk {};
                bool              enabled {};
                /// The site has branched to the thunk at least once.
                bool    published {};
                options opts {};
            };

            static auto bytes(const std::uint32_t &disp) -> std::span<const std::uint8_t> {
                return {reinterpret_cast<const std::uint8_t *>(&disp), sizeof(disp)};
            }

            static auto out_of_reach([[maybe_unused]] std::uintptr_t next,
                                     [[maybe_unused]] std::uintptr_t destination) -> bool {
#    ifdef SHNG_ARCH_X64
                const auto delta = static_cast<std::intptr_t>(destination - next);
                return delta < INT32_MIN || delta > INT32_MAX;
#    else
                // Address arithmetic wraps at 32 bits, so every destination is in reach.
                return false;
#    endif
            }

            /// Writes `to` over the displacement if it still holds `from`, with threads frozen.
            /// True if it was written, false if the site held something else and was left alone.
            auto write_frozen(std::span<const threads::ip_map> maps,
                              const std::uint32_t             &from,
                              const std::uint32_t             &to) -> std::expected<bool, error> {
                if constexpr (requires { P::memory::prepare(); }) {
                    P::memory::prepare();
                }
                bool wrote = false;
                auto write = [&]() -> std::expected<void, error> {
                    std::uint32_t now {};
                    std::memcpy(&now, reinterpret_cast<const void *>(s_.disp_address), sizeof(now));
                    if (now != from) {
                        return {};
                    }
                    auto r = P::memory::write(s_.disp_address, bytes(to));
                    wrote  = r.has_value();
                    return r;
                };
                if (auto r =
                        P::threads::template run_frozen<typename P::memory>(maps, write, s_.opts);
                    !r) {
                    return std::unexpected {r.error()};
                }
                return wrote;
            }

            state s_ {};
        };

        /// Typed interface shared by every call_site_hook specialization. `Derived` is the
        /// specialization, `Sig` its function type with any calling convention.
        template<class Derived, class Sig, policy_pack P>
        class typed_call_site_hook {
          public:
            using fn_type = Sig *;

            /// Redirects the `call rel32` or `jmp rel32` at `site` to `destination`, recording
            /// its old target as original(). On x64, a destination out of rel32 reach of the
            /// site gets a 14-byte absolute-jump thunk from P::alloc within reach, which the
            /// displacement then targets; nothing is allocated otherwise. Unless
            /// `o.start_disabled`, the hook is then enabled. Fails with errc::invalid_argument
            /// for a null site or destination, a site that is not mapped and readable, or one
            /// that is not a `call`/`jmp` with a 4-byte displacement (`jmp rel8`, `jcc`, indirect
            /// branches and other instructions are rejected); with the allocator's error if no
            /// thunk fits within reach; and with the memory or thread policy's error from enable.
            /// A failed create leaves the site unchanged and nothing allocated.
            [[nodiscard]] static auto create(void *site, fn_type destination, const options &o = {})
                -> std::expected<Derived, error> {
                auto hook =
                    basic_call_site_hook<P>::create(reinterpret_cast<std::uintptr_t>(site),
                                                    reinterpret_cast<std::uintptr_t>(destination),
                                                    o);
                if (!hook) {
                    return std::unexpected {hook.error()};
                }
                Derived out;
                static_cast<typed_call_site_hook &>(out).hook_ = std::move(*hook);
                return out;
            }

            /// The branch target before the hook, called directly (not through the site); null
            /// for an empty hook.
            [[nodiscard]] auto original() const -> fn_type {
                return reinterpret_cast<fn_type>(hook_.original());
            }
            /// Address of the hooked branch instruction; 0 for an empty hook.
            [[nodiscard]] auto site() const -> std::uintptr_t { return hook_.site(); }
            [[nodiscard]] auto destination() const -> fn_type {
                return reinterpret_cast<fn_type>(hook_.destination());
            }
            /// Writes the new displacement. errc::already_enabled if the hook is enabled,
            /// errc::invalid_argument if the site no longer holds the displacement found at
            /// create.
            [[nodiscard]] auto enable() -> std::expected<void, error> { return hook_.enable(); }
            /// Writes the old displacement back if the site still holds this hook's; if
            /// something else replaced it since, leaves it alone and still succeeds. The thunk,
            /// if any, is kept and still jumps to the destination. errc::not_enabled if the hook
            /// is not enabled.
            [[nodiscard]] auto disable() -> std::expected<void, error> { return hook_.disable(); }
            [[nodiscard]] auto enabled() const -> bool { return hook_.enabled(); }
            /// Disables, leaving an empty hook. A thunk the site has ever branched to stays
            /// allocated; one that never was (start_disabled without an enable) is freed.
            void reset() { hook_.reset(); }
            /// True unless the hook is empty (default-constructed, moved from or reset).
            explicit operator bool() const { return static_cast<bool>(hook_); }

          private:
            friend Derived;
            typed_call_site_hook() = default;

            basic_call_site_hook<P> hook_;
        };
    } // namespace detail

    /// Redirects one `call rel32` or `jmp rel32` instruction to a function with the same
    /// signature by rewriting its 4-byte displacement; the rest of the code is untouched.
    /// `Sig` is a function type `R(A...)`; on x86 it may carry a calling convention, as for
    /// inline_hook. original() is the old branch target, so the destination can call it.
    /// x86 and x64 only.
    ///
    /// Lifetime: move-only; destroying or resetting the hook disables it. The code at the site
    /// must stay mapped while the hook is enabled. A thread already running the destination
    /// when the hook is disabled keeps running it, so keep the destination callable until such
    /// calls are done. A thunk (x64, far destination) is 16 bytes; once the site has branched
    /// to it, a later hook may have recorded it as its original, so it is never freed and keeps
    /// jumping to the destination. A thunk that was never published (a failed create, or
    /// start_disabled without an enable) is freed on reset.
    ///
    /// Stacking: a later hook on the same site records the earlier hook's destination (or
    /// thunk) as its original. Hooks on one site must be reset or destroyed in reverse order of
    /// creation. Disabling writes the old displacement back only if the site still holds this
    /// hook's, so resetting an earlier hook first leaves the later one in place, but the later
    /// hook's reset then writes back the earlier hook's destination (or thunk). An enable fails
    /// once the site no longer holds the displacement found at create.
    ///
    /// Threading: the displacement is written inside P::threads::run_frozen, since it sits
    /// inside an instruction another thread may be about to execute, and it is neither aligned
    /// nor guaranteed to stay within one cache line. No instruction is moved, so both enable
    /// and disable pass the site mapped to itself: a no-op for policies that suspend every
    /// thread, and the page a trap policy (threads::win_trap) must trap, or fall back to
    /// suspending everything if it cannot. The displacement is compared with the expected one
    /// inside run_frozen, right before the write. Disabling also remaps a thread stopped on the
    /// thunk to the old target. The observer sees on_unpatch only when disable actually writes the
    /// old displacement back. A hook object itself is not thread-safe.
    template<class Sig, policy_pack Policies = default_policies>
    class call_site_hook;

// One specialization per calling convention keyword, as for inline_hook.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define SHNG_DETAIL_CALL_SITE_HOOK(CC)                                                        \
        template<class R, class... A, policy_pack P>                                              \
        class call_site_hook<R CC(A...), P>                                                       \
            : public detail::typed_call_site_hook<call_site_hook<R CC(A...), P>, R CC(A...), P> { \
        };

    SHNG_DETAIL_CALL_SITE_HOOK()
#    ifdef SHNG_ARCH_X86
#        ifdef _MSC_VER
    SHNG_DETAIL_CALL_SITE_HOOK(__stdcall)
    SHNG_DETAIL_CALL_SITE_HOOK(__fastcall)
    SHNG_DETAIL_CALL_SITE_HOOK(__vectorcall)
// MSVC and GCC accept thiscall only on member functions.
#            ifdef __clang__
    SHNG_DETAIL_CALL_SITE_HOOK(__thiscall)
#            endif
#        else
    SHNG_DETAIL_CALL_SITE_HOOK(__attribute__((stdcall)))
    SHNG_DETAIL_CALL_SITE_HOOK(__attribute__((fastcall)))
#            ifdef __clang__
    SHNG_DETAIL_CALL_SITE_HOOK(__attribute__((thiscall)))
    SHNG_DETAIL_CALL_SITE_HOOK(__attribute__((vectorcall)))
#            endif
#        endif
#    endif

#    undef SHNG_DETAIL_CALL_SITE_HOOK
} // namespace shng

#endif
