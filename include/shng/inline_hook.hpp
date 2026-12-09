#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <expected>
#include <span>
#include <utility>

#include <shng/config.hpp>
#include <shng/detail/engine.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/default_policies.hpp>

namespace shng {
    template<policy_pack P>
    class batch;

    template<policy_pack P>
    class mid_hook;

    namespace detail {
        /// Signature-independent part of inline_hook. `Kind` is what the observer is told the
        /// patch belongs to.
        template<policy_pack P, patch_kind Kind = patch_kind::inline_hook>
        class basic_inline_hook {
          public:
            basic_inline_hook()                                              = default;
            basic_inline_hook(const basic_inline_hook &)                     = delete;
            auto operator=(const basic_inline_hook &) -> basic_inline_hook & = delete;
            basic_inline_hook(basic_inline_hook &&other) noexcept
                : s_(std::exchange(other.s_, {})) {}
            auto operator=(basic_inline_hook &&other) noexcept -> basic_inline_hook & {
                if (this != &other) {
                    reset();
                    s_ = std::exchange(other.s_, {});
                }
                return *this;
            }
            ~basic_inline_hook() { reset(); }

            /// Tries each form of P::patch in order, then enables once; see inline_hook::create.
            [[nodiscard]] static auto
                create(std::uintptr_t target, std::uintptr_t destination, const options &o)
                    -> std::expected<basic_inline_hook, error> {
                if (target == 0 || destination == 0) {
                    return make_error(errc::invalid_argument, target);
                }
#ifdef SHNG_ARCH_ARM32
                // Bit 0 clear selects A32, which is word-aligned code; checked before any form
                // allocates a trampoline.
                if ((destination & 3U) == 2U) {
                    return make_error(errc::invalid_argument, target);
                }
#endif
                error total {};
                for (const jump_form form : std::span<const jump_form> {P::patch::forms}) {
                    auto hook = create_form(form, target, destination, o);
                    if (!hook) {
                        record_attempt(total, form, hook.error());
                        if (is_breakpoint_refusal(hook.error())) {
                            break;
                        }
                        continue;
                    }
                    // Every form writes the same target, so an enable failure is not retried.
                    // On failure the hook is destroyed unpatched, which frees the trampoline.
                    if (!o.start_disabled) {
                        if (auto r = hook->enable(); !r) {
                            return std::unexpected {r.error()};
                        }
                    }
                    return hook;
                }
                if (total.attempt_count == 0) {
                    return make_error(errc::invalid_argument, target);
                }
                return std::unexpected {total};
            }

            [[nodiscard]] auto target() const -> std::uintptr_t { return s_.target; }
            [[nodiscard]] auto destination() const -> std::uintptr_t { return s_.destination; }
            [[nodiscard]] auto original_entry() const -> std::uintptr_t {
                return s_.original_entry;
            }
            [[nodiscard]] auto original_bytes() const -> std::span<const std::uint8_t> {
                return {s_.original.data(), s_.patch_size};
            }
            [[nodiscard]] auto form() const -> jump_form { return s_.form; }
            [[nodiscard]] auto enabled() const -> bool { return s_.enabled; }
            explicit           operator bool() const { return s_.target != 0; }

            [[nodiscard]] auto enable() -> std::expected<void, error> {
                if (s_.target == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (s_.enabled) {
                    return make_error(errc::already_enabled, s_.target);
                }
                if (const auto trap =
                        bp::published_in(s_.patch_address, s_.patch_address + s_.patch_size);
                    trap != 0) {
                    return make_error(errc::invalid_argument, trap);
                }
                const std::span<const std::uint8_t> bytes {s_.patch.data(), s_.patch_size};
                if (auto r = write_frozen({s_.maps.data(), s_.map_count}, bytes); !r) {
                    return r;
                }
                s_.enabled = true;
                P::observer::on_patch(s_.patch_address, original_bytes(), bytes, Kind);
                return {};
            }

            [[nodiscard]] auto disable() -> std::expected<void, error> {
                if (s_.target == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (!s_.enabled) {
                    return make_error(errc::not_enabled, s_.target);
                }
                if (auto r = write_frozen({s_.back_maps.data(), s_.back_count}, original_bytes());
                    !r) {
                    return r;
                }
                s_.enabled = false;
                P::observer::on_unpatch(s_.patch_address, original_bytes(), Kind);
                return {};
            }

            void reset() {
                if (s_.target == 0) {
                    return;
                }
                // A patch that cannot be removed still jumps into the trampoline, so it leaks.
                if (!s_.enabled || disable()) {
                    P::alloc::free(s_.trampoline);
                }
                s_ = {};
            }

          private:
            template<policy_pack>
            friend class shng::batch;
            template<policy_pack>
            friend class shng::mid_hook;

            struct state {
                std::uintptr_t                   target {};
                std::uintptr_t                   destination {};
                std::uintptr_t                   original_entry {};
                std::uintptr_t                   patch_address {};
                alloc::allocation                trampoline {};
                std::array<std::uint8_t, 32>     patch {};
                std::array<std::uint8_t, 32>     original {};
                std::size_t                      patch_size {};
                decltype(inline_plan::maps)      maps {};
                std::uint8_t                     map_count {};
                decltype(inline_plan::back_maps) back_maps {};
                std::uint8_t                     back_count {};
                jump_form                        form {};
                bool                             enabled {};
                options                          opts {};
            };

            /// Creates the disabled hook for one form. The trampoline goes where the analysis
            /// says, narrowed to `within` (mid_hook keeps it in reach of its stub).
            static auto create_form(jump_form         form,
                                    std::uintptr_t    target,
                                    std::uintptr_t    destination,
                                    const options    &o,
                                    alloc::near_range within = alloc::anywhere)
                -> std::expected<basic_inline_hook, error> {
                // A mid hook's inner hook patches an arbitrary address.
                constexpr patch_site site = Kind == patch_kind::mid_hook
                                                ? patch_site::any_address
                                                : patch_site::function_entry;
                const auto           a    = analyze_inline(target, form, o, site);
                if (!a) {
                    return std::unexpected {a.error()};
                }
                // Not std::max/min: a consumer may include <windows.h> without NOMINMAX.
                const alloc::near_range &t = a->trampoline_range;
                const alloc::near_range  range {.lo = t.lo > within.lo ? t.lo : within.lo,
                                                .hi = t.hi < within.hi ? t.hi : within.hi};
                const auto               mem = P::alloc::allocate(a->trampoline_size, range, o);
                if (!mem) {
                    return std::unexpected {mem.error()};
                }
                const auto plan = plan_inline(*a, destination, *mem);
                if (!plan) {
                    P::alloc::free(*mem);
                    return std::unexpected {plan.error()};
                }
                // The trampoline would copy a breakpoint hook's trap, or a hardware hook's slot
                // would jump back into the patch.
                if (const auto trap = bp::published_in(plan->patch_address,
                                                       plan->patch_address + plan->patch_size);
                    trap != 0) {
                    P::alloc::free(*mem);
                    return make_error(errc::invalid_argument, trap);
                }
                std::memcpy(reinterpret_cast<void *>(mem->write),
                            plan->trampoline.data(),
                            plan->trampoline_size);
                os::flush_icache(mem->exec, plan->trampoline_size);

                basic_inline_hook hook;
                hook.s_ = state {.target         = target,
                                 .destination    = destination,
                                 .original_entry = plan->original_entry,
                                 .patch_address  = plan->patch_address,
                                 .trampoline     = *mem,
                                 .patch          = plan->patch,
                                 .original       = plan->original,
                                 .patch_size     = plan->patch_size,
                                 .maps           = plan->maps,
                                 .map_count      = plan->map_count,
                                 .back_maps      = plan->back_maps,
                                 .back_count     = plan->back_count,
                                 .form           = form,
                                 .enabled        = false,
                                 .opts           = o};
                return hook;
            }

            auto write_frozen(std::span<const threads::ip_map> maps,
                              std::span<const std::uint8_t> bytes) -> std::expected<void, error> {
                if constexpr (requires { P::memory::prepare(); }) {
                    P::memory::prepare();
                }
                auto write = [&]() -> std::expected<void, error> {
                    return P::memory::write(s_.patch_address, bytes);
                };
                return P::threads::template run_frozen<typename P::memory>(maps, write, s_.opts);
            }

            state s_ {};
        };

        /// Typed interface shared by every inline_hook specialization. `Derived` is the
        /// specialization, `Sig` its function type with any calling convention.
        template<class Derived, class Sig, policy_pack P>
        class typed_inline_hook {
          public:
            using fn_type = Sig *;

            /// Hooks `target` so it jumps to `destination`. Each form in P::patch::forms is tried
            /// in order; a form that fails leaves no allocation behind and the next is tried. If
            /// every form fails, the error of the last one is returned with every attempt
            /// recorded. Unless `o.start_disabled`, the hook of the first form that succeeds is
            /// then enabled once; if that fails, its error is returned as is, with no attempts
            /// recorded, and no other form is tried.
            ///
            /// On ARM64, rel32 patches the target with `B` straight to `destination` when that
            /// is in reach, and otherwise to a `LDR x16, #8; BR x16` thunk at the start of the
            /// trampoline, which clobbers x16 on entry to the destination as a linker veneer
            /// would. The trampoline returns to the target with a direct `B`, so it must lie
            /// within +/-128 MiB of it (errc::no_memory_in_range from alloc::nearby otherwise,
            /// leaving the target untouched); original() starts with `BTI jc` and clobbers
            /// nothing. A landing pad at the target stays one, so indirect calls into a
            /// BTI-guarded function keep working: a `BTI c`/`j`/`jc` is left in place and the
            /// patch goes after it, and a `PACIASP`/`PACIBSP` becomes `BTI c` followed by the
            /// patch, with the PACIxSP moved into original(), so `destination` is entered with LR
            /// unsigned. abs_indirect (patch::abs_only) needs
            /// `o.allow_scratch_clobber` and otherwise fails with
            /// errc::ip_relative_out_of_range; see options::allow_scratch_clobber for what it
            /// permits. A target that is not 4-byte aligned fails with errc::invalid_argument.
            ///
            /// On RV64, rel32 patches the target with `AUIPC t1, hi; JALR x0, lo(t1)` (8 bytes) to
            /// `destination` when that is within +/-2 GiB, and otherwise to an absolute thunk at
            /// the start of the trampoline, which loads t1 too. t1 is dead at every function entry
            /// under the psABI's call-clobber rules (each `tail` call clobbers it; see the class
            /// docs for callers built to narrower ones), so the hook needs no opt-in there; for a
            /// target that is not a function entry, set `o.scratch_register` to a register known
            /// dead there and after the stolen instructions, and it replaces t1.
            /// The trampoline must lie within +/-2 GiB of the target. original() returns with
            /// `JAL x0` when that reaches, else through R, which also carries any far branch
            /// among the stolen instructions: the first of t1, t3, t4, t5, t6 that no stolen
            /// instruction references, or with `o.scratch_register` set, that register alone. If
            /// no candidate is left, creation fails with errc::unsupported_instruction.
            /// abs_indirect (patch::abs_only) is the 20- to 26-byte absolute form through the
            /// same register and lets the trampoline lie anywhere; it steals at most 8
            /// instructions, so on a prologue of compressed ones it often fails with
            /// errc::not_enough_space. A target that is not 2-byte aligned fails with
            /// errc::invalid_argument.
            ///
            /// On ARM32, bit 0 of `target` selects its instruction set, as `&func` of a Thumb
            /// function already has it set: the target is decoded and patched as T32 when it is set
            /// and as A32 when it is clear (an A32 target must be 4-byte aligned, or creation fails
            /// with errc::invalid_argument). `destination` carries its own state in bit 0; an A32
            /// destination that is not 4-byte aligned fails with errc::invalid_argument before
            /// anything is allocated. original() returns the trampoline with bit 0 set for a Thumb
            /// target. Nothing generated clobbers a register, so allow_scratch_clobber and
            /// scratch_register have no effect. rel32 patches the target with `B`/`B.W` straight to
            /// `destination` when that is in reach and in the target's state, and otherwise to a
            /// thunk at the start of the trampoline that loads `destination` into pc and so
            /// interworks; the trampoline must then lie within +/-32 MiB (A32) or +/-16 MiB (T32)
            /// of the target. abs_indirect loads `destination` into pc at the target and lets the
            /// trampoline lie anywhere; the default patch::prefer_rel32 falls back to it when no
            /// memory is in rel32 reach. original() returns to the target with `B`/`B.W` when it
            /// reaches, else by loading pc. In T32, stolen bytes past the patch are filled with
            /// 16-bit `NOP`s, and a stolen `IT` takes its whole block (up to four instructions)
            /// with it, so the stolen range ends at the block's end. A target inside an IT block
            /// cannot be recognised as one and is not supported, as a target in the middle of an
            /// instruction is not. A position-independent `LDR rX, [pc, #imm]; ADD rX, pc` pair is
            /// relocated as one load. Other stolen instructions that read pc as a register operand
            /// (for example an `ADD` of pc that does not complete such a pair, or `TBB`/`TBH`), a
            /// pc-relative one inside an IT block, and an `ADR` whose value lies in the stolen
            /// bytes fail with errc::unsupported_instruction. Literal loads are copied into the
            /// trampoline with the value the literal held at creation.
            [[nodiscard]] static auto
                create(fn_type target, fn_type destination, const options &o = {})
                    -> std::expected<Derived, error> {
                return create_at(reinterpret_cast<std::uintptr_t>(target), destination, o);
            }

            /// Same as the typed overload, for a target known only by address.
            [[nodiscard]] static auto
                create(void *target, fn_type destination, const options &o = {})
                    -> std::expected<Derived, error> {
                return create_at(reinterpret_cast<std::uintptr_t>(target), destination, o);
            }

            /// Calls the original function through the trampoline; null for an empty hook.
            [[nodiscard]] auto original() const -> fn_type {
                return reinterpret_cast<fn_type>(hook_.original_entry());
            }
            [[nodiscard]] auto target() const -> std::uintptr_t { return hook_.target(); }
            [[nodiscard]] auto destination() const -> fn_type {
                return reinterpret_cast<fn_type>(hook_.destination());
            }
            /// The bytes the patch replaces, from patch address onward.
            [[nodiscard]] auto original_bytes() const -> std::span<const std::uint8_t> {
                return hook_.original_bytes();
            }
            [[nodiscard]] auto form() const -> jump_form { return hook_.form(); }
            /// Writes the patch. errc::already_enabled if it is in place.
            [[nodiscard]] auto enable() -> std::expected<void, error> { return hook_.enable(); }
            /// Writes the original bytes back. errc::not_enabled if the patch is not in place.
            [[nodiscard]] auto disable() -> std::expected<void, error> { return hook_.disable(); }
            [[nodiscard]] auto enabled() const -> bool { return hook_.enabled(); }
            /// Disables, then frees the trampoline, leaving an empty hook. If disabling fails the
            /// trampoline is leaked, since the target still jumps into it.
            void reset() { hook_.reset(); }
            /// True unless the hook is empty (default-constructed, moved from or reset).
            explicit operator bool() const { return static_cast<bool>(hook_); }

          private:
            friend Derived;
            typed_inline_hook() = default;

            template<policy_pack>
            friend class shng::batch;

            static auto create_at(std::uintptr_t target, fn_type destination, const options &o)
                -> std::expected<Derived, error> {
                auto hook =
                    basic_inline_hook<P>::create(target,
                                                 reinterpret_cast<std::uintptr_t>(destination),
                                                 o);
                if (!hook) {
                    return std::unexpected {hook.error()};
                }
                Derived out;
                static_cast<typed_inline_hook &>(out).hook_ = std::move(*hook);
                return out;
            }

            basic_inline_hook<P> hook_;
        };
    } // namespace detail

    /// Redirects a function to another with the same signature, keeping a trampoline that runs
    /// the original. `Sig` is a function type `R(A...)`; on x86 it may carry a calling convention
    /// (`R __stdcall(A...)`, or the GCC/Clang attribute form). Destroying the hook disables it,
    /// then frees the trampoline.
    ///
    /// Callers must follow the psABI's call-clobber rules, on every architecture: the destination
    /// may clobber every register the psABI lets a call clobber. A caller built to rely on a
    /// narrower set for a callee it knows, as GCC does with -fipa-ra (on by default from -O2) for
    /// a direct call to a function that binds locally, may keep a value in such a register across
    /// the call, and hooking that callee breaks it. Build such callers with -fno-ipa-ra. mid_hook
    /// is not affected, as its stub saves every register around the callback.
    ///
    /// Hooks stacked on one target (a later inline_hook or mid_hook created on a target an
    /// earlier one already patched) must be reset or destroyed in reverse order of creation.
    /// Otherwise the earlier hook's disable writes its original bytes over the later patch, and
    /// the later hook's disable then writes back a jump into the earlier hook's freed trampoline.
    template<class Sig, policy_pack Policies = default_policies>
    class inline_hook;

// One specialization per calling convention keyword. A plain `R(A...)` already is the default
// convention (__cdecl), so building with a different default (/Gz, /Gr, /Gv) makes the plain
// specialization collide with the matching keyword one.
// The calling convention is a keyword or attribute, which only a macro can paste into a type.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define SHNG_DETAIL_INLINE_HOOK(CC)              \
    template<class R, class... A, policy_pack P> \
    class inline_hook<R CC(A...), P>             \
        : public detail::typed_inline_hook<inline_hook<R CC(A...), P>, R CC(A...), P> {};

// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define SHNG_DETAIL_DEFAULT_CC
    SHNG_DETAIL_INLINE_HOOK(SHNG_DETAIL_DEFAULT_CC)
#ifdef SHNG_ARCH_X86
#    ifdef _MSC_VER
    SHNG_DETAIL_INLINE_HOOK(__stdcall)
    SHNG_DETAIL_INLINE_HOOK(__fastcall)
    SHNG_DETAIL_INLINE_HOOK(__vectorcall)
// MSVC and GCC accept thiscall only on member functions.
#        ifdef __clang__
    SHNG_DETAIL_INLINE_HOOK(__thiscall)
#        endif
#    else
    SHNG_DETAIL_INLINE_HOOK(__attribute__((stdcall)))
    SHNG_DETAIL_INLINE_HOOK(__attribute__((fastcall)))
#        ifdef __clang__
    SHNG_DETAIL_INLINE_HOOK(__attribute__((thiscall)))
    SHNG_DETAIL_INLINE_HOOK(__attribute__((vectorcall)))
#        endif
#    endif
#endif

#undef SHNG_DETAIL_INLINE_HOOK
#undef SHNG_DETAIL_DEFAULT_CC
} // namespace shng
