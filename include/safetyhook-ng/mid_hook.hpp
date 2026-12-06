#pragma once

#include <cstddef>
#include <cstdint>

#include <concepts>
#include <expected>
#include <memory>
#include <new>
#include <span>
#include <type_traits>
#include <utility>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>

namespace shng {
    /// Mid-hook callback.
    using mid_fn = void (*)(context &);
    /// Mid-hook callback with the user pointer given to mid_hook::create.
    using mid_user_fn = void(SHNG_MID_CC *)(context &, void *user);

    namespace detail {
        /// Copies the native mid-hook stub to `stub.write`, patches its callback, user and resume
        /// slots there (on ARM64 also the `B resume`, on RV64 the `JAL x0, resume`, it continues
        /// with when ctx.pc is unchanged; on ARM32 `resume` is stored with bit 0 clear, and the D32
        /// word says whether the CPU has 32 D registers) and flushes the instruction cache at
        /// `stub.exec`. Fails with errc::not_enough_space if `stub` is smaller than the stub, with
        /// errc::invalid_argument for a null allocation, callback or resume address, and on ARM64
        /// and RV64 with errc::ip_relative_out_of_range if `resume` is out of B (JAL) reach of the
        /// stub.
        SHNG_API auto build_mid_stub(const alloc::allocation &stub,
                                     mid_user_fn              fn,
                                     void                    *user,
                                     std::uintptr_t           resume) -> std::expected<void, error>;

        /// Bytes allocated for a stub; at least the largest native stub (SysV x64, 574 bytes;
        /// AAPCS64 is 400, RV64 LP64D 368, ARM32 EABI hard-float 268).
        inline constexpr std::size_t k_mid_stub_alloc = 576;

#ifdef SHNG_ARCH_ARM64
        /// `B` reaches [-128 MiB, +128 MiB).
        inline constexpr std::uintptr_t k_mid_b_reach = std::uintptr_t {1} << 27;
#elifdef SHNG_ARCH_RV64
        /// `JAL` reaches [-1 MiB, +1 MiB).
        inline constexpr std::uintptr_t k_mid_jal_reach = std::uintptr_t {1} << 20;
#elifdef SHNG_ARCH_ARM32
        /// Offset of the ARM32 stub's Thumb entry, where a Thumb target's patch lands; its A32
        /// entry is at offset 0.
        inline constexpr std::size_t k_mid_thumb_entry = 12;
#endif
    } // namespace detail

    /// Diverts execution at an arbitrary instruction into a callback that sees, and may change,
    /// the registers (see shng::context for the fields and the resume rules), then resumes at the
    /// relocated original instructions or wherever the callback redirected to.
    ///
    /// The target is overwritten with an inline-hook jump (5 bytes for rel32, 14 for the x64
    /// absolute form, 4 on ARM64: placed after a BTI pad, or 8 for `BTI c; B` over a PACIASP or
    /// PACIBSP; on RV64 4, or 8 with options::scratch_register; on ARM32 4, or 8 or 10 for
    /// abs_indirect) that must be covered by whole instructions before the function ends, as for
    /// inline_hook.
    ///
    /// On x86/x64 the stub saves and restores the general-purpose registers, flags and
    /// xmm0-xmm15 (xmm0-xmm7 on x86). It does not save the upper halves of YMM/ZMM registers,
    /// xmm16-xmm31, the AVX-512 mask registers, MXCSR or the x87 state, so a callback that
    /// changes any of them changes them for the hooked code too. The direction flag is clear
    /// during the callback and restored afterwards.
    ///
    /// On ARM64 (Linux and Windows) the patch is always `B stub` (jump_form::rel32). The stub
    /// is allocated within +/-128 MiB of the target, so no x16 thunk is ever placed there; if no
    /// memory is in reach, the allocator's error (errc::no_memory_in_range for alloc::nearby
    /// and alloc::pool) is returned and the target is left untouched. jump_form::abs_indirect
    /// fails with errc::ip_relative_out_of_range, even with options::allow_scratch_clobber. The
    /// trampoline is kept within B reach of both the target and the stub. The stub starts with
    /// `BTI j` and builds its frame directly below the entry sp (AAPCS64 has no red zone), which
    /// must be 16-byte aligned at the hooked instruction: a target where code has sp
    /// temporarily misaligned is not supported. It saves and restores x0-x30, nzcv, fpsr, fpcr and
    /// q0-q31. It does not save the SVE or SME state, and restoring q0-q31 zeroes the bits of each
    /// SVE Z register above 128. With ctx.pc unchanged, every register is restored and a direct `B`
    /// resumes at the trampoline, so nothing is clobbered; if the callback changed ctx.pc, x16 is
    /// clobbered (it holds the new pc, reached through `BR x16`). ctx.sp is the entry sp and
    /// writing it has no effect; x18 is passed through like any other register. See arm64::context.
    ///
    /// On RV64 (Linux and FreeBSD) a mid hook targets an arbitrary address, where no register is
    /// known dead, so by default the patch is `JAL x0, stub` (4 bytes, jump_form::rel32,
    /// nothing clobbered) and the stub and its trampoline are allocated within +/-1 MiB of the
    /// target. Free memory that close is often unavailable; then the allocator's error
    /// (errc::no_memory_in_range for alloc::nearby and alloc::pool) is returned and the target
    /// is left untouched. Setting options::scratch_register to a register dead at the target and
    /// after the stolen instructions lets the patch and the trampoline's jump back go through it
    /// (`AUIPC r, hi; JALR x0, lo(r)`, 8 bytes, +/-2 GiB), clobbering only that register; without
    /// it, stolen instructions whose relocation needs a register fail with
    /// errc::ip_relative_out_of_range, and jump_form::abs_indirect fails with that error too. The
    /// trampoline is kept within JAL reach of the stub. The stub builds its frame directly below
    /// the entry sp (the psABI has no red zone and keeps sp 16-byte aligned throughout a
    /// function, so a target where code has sp misaligned is not supported). It saves and
    /// restores x1-x31, f0-f31 (as 64-bit values) and fcsr; gp and tp are passed through and never
    /// changed by the stub. It does not save the vector (RVV) state. With ctx.pc unchanged, every
    /// register is restored and a direct `JAL x0` resumes at the trampoline, so nothing is
    /// clobbered; if the callback changed ctx.pc, t1 is clobbered (it holds the new pc, reached
    /// through `JALR x0, 0(t1)`). ctx.sp is the entry sp and writing it has no effect. See
    /// rv64::context.
    ///
    /// On ARM32 (Linux and FreeBSD) bit 0 of `target` selects its instruction set, as for
    /// inline_hook: set for Thumb (T32), clear for A32. The patch is `B`/`B.W` to the stub
    /// (jump_form::rel32), or `LDR pc` to it (jump_form::abs_indirect, 8 bytes, 10 at a 2-mod-4
    /// Thumb target), which the default patch::prefer_rel32 falls back to when no memory is in
    /// `B`/`B.W` reach. Neither clobbers a register, so an ARM32 mid hook never fails for reach,
    /// and allow_scratch_clobber and scratch_register have no effect. A Thumb target's patch
    /// lands in Thumb state on the stub's Thumb entry, a `BX pc` that switches to the stub's A32
    /// code without touching a register; an A32 target's lands on its A32 entry. The stub builds
    /// its frame 8-byte aligned below the entry sp (AAPCS has no red zone, and sp is only
    /// 4-aligned inside a function), so the callback is entered with an aligned sp. It saves and
    /// restores r0-r12, lr, the N, Z, C, V, Q and GE flags, fpscr, d0-d15 and, when the CPU has
    /// 32 D registers (`HWCAP_VFPD32`, read once), d16-d31; on a D16 CPU ctx.d16-ctx.d31 read as
    /// zero. ctx.pc starts as the relocated original instructions with bit 0 clear, and the T bit
    /// (bit 5) of ctx.cpsr as the target's state. The stub restores every register and resumes
    /// by loading pc from memory, which interworks into the state ctx.cpsr's T bit gives, so
    /// nothing is clobbered whether or not the callback changed ctx.pc; redirecting into the
    /// other state means flipping that bit along with ctx.pc. ctx.sp is the entry sp and writing
    /// it has no effect. See arm32::context.
    ///
    /// The Win64 and Windows ARM64 stubs have no unwind information: stack walks through the
    /// callback stop at the stub, and an exception (SEH or C++) must not propagate out of the
    /// callback.
    ///
    /// Move-only. Destroying the hook disables it, then frees the stub, then destroys the
    /// callable (if any). If disabling fails, all three are leaked, since the target still
    /// jumps into the stub.
    ///
    /// As for inline_hook, hooks stacked on one target must be reset or destroyed in reverse
    /// order of creation, or an earlier hook's disable overwrites the later patch and the later
    /// hook's disable writes back a jump into freed memory.
    template<policy_pack Policies = default_policies>
    class mid_hook {
      public:
        mid_hook()                                     = default;
        mid_hook(const mid_hook &)                     = delete;
        auto operator=(const mid_hook &) -> mid_hook & = delete;
        mid_hook(mid_hook &&other) noexcept
            : inner_(std::move(other.inner_)),
              stub_(std::exchange(other.stub_, {})),
              box_(std::exchange(other.box_, {})) {}
        auto operator=(mid_hook &&other) noexcept -> mid_hook & {
            if (this != &other) {
                reset();
                inner_ = std::move(other.inner_);
                stub_  = std::exchange(other.stub_, {});
                box_   = std::exchange(other.box_, {});
            }
            return *this;
        }
        ~mid_hook() { reset(); }

        /// Hooks the instruction at `target` so `fn` runs before it. Each form in
        /// Policies::patch::forms is tried in order, with the stub allocated where that form's
        /// jump reaches it; every failed attempt is recorded as for inline_hook. Unless
        /// `o.start_disabled`, the hook is then enabled once, and an enable failure is returned
        /// as is, as for inline_hook. A null `target` or `fn` fails with errc::invalid_argument.
        [[nodiscard]] static auto create(void *target, mid_fn fn, const options &o = {})
            -> std::expected<mid_hook, error> {
            if (fn == nullptr) {
                return make_error(errc::invalid_argument, reinterpret_cast<std::uintptr_t>(target));
            }
            return create_with(target, &call_fn, reinterpret_cast<void *>(fn), {}, o);
        }

        /// As above, with `user` passed to `fn` on every call.
        [[nodiscard]] static auto
            create(void *target, mid_user_fn fn, void *user, const options &o = {})
                -> std::expected<mid_hook, error> {
            if (fn == nullptr) {
                return make_error(errc::invalid_argument, reinterpret_cast<std::uintptr_t>(target));
            }
            return create_with(target, fn, user, {}, o);
        }

        /// As above, with a callable (such as a capturing lambda) moved or copied into a box
        /// allocated from shng::current_heap() and owned by the hook. Fails with
        /// errc::bad_allocation if the heap returns null.
        template<class F>
            requires std::invocable<F &, context &>
        [[nodiscard]] static auto create(void *target, F &&callable, const options &o = {})
            -> std::expected<mid_hook, error> {
            using T = std::remove_cvref_t<F>;
            // Placement new writes through `space`, which the check does not see.
            // NOLINTNEXTLINE(misc-const-correctness)
            void *space = current_heap().allocate(sizeof(T), alignof(T));
            if (space == nullptr) {
                return make_error(errc::bad_allocation);
            }
            // The box owns the object and destroys it through destroy_box.
            // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
            T *obj = ::new (space) T(std::forward<F>(callable));
            return create_with(target, &call_box<T>, obj, box {obj, &destroy_box<T>}, o);
        }

        [[nodiscard]] auto target() const -> std::uintptr_t { return inner_.target(); }
        /// The jump form the patch uses.
        [[nodiscard]] auto form() const -> jump_form { return inner_.form(); }
        /// The bytes the patch replaces, from the target onward.
        [[nodiscard]] auto original_bytes() const -> std::span<const std::uint8_t> {
            return inner_.original_bytes();
        }
        /// Writes the patch. errc::already_enabled if it is in place.
        [[nodiscard]] auto enable() -> std::expected<void, error> { return inner_.enable(); }
        /// Writes the original bytes back. errc::not_enabled if the patch is not in place.
        [[nodiscard]] auto disable() -> std::expected<void, error> { return inner_.disable(); }
        [[nodiscard]] auto enabled() const -> bool { return inner_.enabled(); }
        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return static_cast<bool>(inner_); }

        /// Disables, then frees the stub and destroys the callable, leaving an empty hook. If
        /// disabling fails, everything is leaked, since the target still jumps into the stub.
        void reset() {
            if (inner_) {
                if (inner_.enabled() && !inner_.disable()) {
                    inner_.s_ = {};
                    stub_     = {};
                    box_      = {};
                    return;
                }
                inner_.reset();
            }
            if (stub_.exec != 0) {
                Policies::alloc::free(stub_);
                stub_ = {};
            }
            if (box_.object != nullptr) {
                box_.destroy(box_.object);
                box_ = {};
            }
        }

      private:
        using inner_hook = detail::basic_inline_hook<Policies, patch_kind::mid_hook>;

        /// A heap-allocated callable and the function that destroys and frees it.
        struct box {
            void *object {};
            void (*destroy)(void *) {};
        };

        static void SHNG_MID_CC call_fn(context &ctx, void *user) {
            reinterpret_cast<mid_fn>(user)(ctx);
        }

        template<class T>
        static void SHNG_MID_CC call_box(context &ctx, void *user) {
            (*static_cast<T *>(user))(ctx);
        }

        template<class T>
        static void destroy_box(void *object) {
            std::destroy_at(static_cast<T *>(object));
            current_heap().deallocate(object, sizeof(T), alignof(T));
        }

        /// Takes ownership of `b`, which is destroyed on failure.
        static auto create_with(void *target, mid_user_fn fn, void *user, box b, const options &o)
            -> std::expected<mid_hook, error> {
            mid_hook out;
            out.box_     = b;
            const auto t = reinterpret_cast<std::uintptr_t>(target);
            if (t == 0) {
                return make_error(errc::invalid_argument, t);
            }
            error total {};
            bool  installed = false;
            for (const jump_form form : std::span<const jump_form> {Policies::patch::forms}) {
                auto r = out.install(form, t, fn, user, o);
                if (r) {
                    installed = true;
                    break;
                }
                detail::record_attempt(total, form, r.error());
                if (detail::is_breakpoint_refusal(r.error())) {
                    break;
                }
            }
            if (!installed) {
                if (total.attempt_count == 0) {
                    return make_error(errc::invalid_argument, t);
                }
                return std::unexpected {total};
            }
            if (!o.start_disabled) {
                // On failure `out` is destroyed unpatched, which frees everything.
                if (auto r = out.enable(); !r) {
                    return std::unexpected {r.error()};
                }
            }
            return out;
        }

        /// Where the trampoline may go for a stub at `stub`. On ARM64 the stub resumes into it
        /// with a direct B and on RV64 with `JAL x0`, so it must also lie in B (JAL) reach of the
        /// stub; the x86 stubs resume through an absolute address.
        static auto trampoline_range_for([[maybe_unused]] const alloc::allocation &stub,
                                         [[maybe_unused]] std::size_t              trampoline_size)
            -> alloc::near_range {
#ifdef SHNG_ARCH_ARM64
            return alloc::range_around(stub.exec,
                                       stub.exec + detail::k_mid_stub_alloc,
                                       detail::k_mid_b_reach - trampoline_size);
#elifdef SHNG_ARCH_RV64
            return alloc::range_around(stub.exec,
                                       stub.exec + detail::k_mid_stub_alloc,
                                       detail::k_mid_jal_reach - trampoline_size);
#else
            return alloc::anywhere;
#endif
        }

        /// Where the patch at `target` enters the stub at `stub`: on ARM32 the entry for the
        /// target's state, with bit 0 set for Thumb; elsewhere the stub's start.
        static auto stub_entry([[maybe_unused]] std::uintptr_t target, std::uintptr_t stub)
            -> std::uintptr_t {
#ifdef SHNG_ARCH_ARM32
            if ((target & 1U) != 0) {
                return (stub + detail::k_mid_thumb_entry) | 1U;
            }
#endif
            return stub;
        }

        /// Allocates the stub where `form` reaches it, creates the disabled inner hook to it and
        /// builds the stub to resume through the inner hook's trampoline. Leaves nothing behind
        /// on failure.
        auto install(jump_form      form,
                     std::uintptr_t target,
                     mid_user_fn    fn,
                     void          *user,
                     const options &o) -> std::expected<void, error> {
#ifdef SHNG_ARCH_ARM64
            // The absolute form would reach the stub through x16, clobbering it at the target.
            if (form == jump_form::abs_indirect) {
                return make_error(errc::ip_relative_out_of_range, target);
            }
#endif
            const auto a = detail::analyze_inline(target, form, o, detail::patch_site::any_address);
            if (!a) {
                return std::unexpected {a.error()};
            }
            const auto mem =
                Policies::alloc::allocate(detail::k_mid_stub_alloc, a->trampoline_range, o);
            if (!mem) {
                return std::unexpected {mem.error()};
            }
            auto inner = inner_hook::create_form(form,
                                                 target,
                                                 stub_entry(target, mem->exec),
                                                 o,
                                                 trampoline_range_for(*mem, a->trampoline_size));
            if (!inner) {
                Policies::alloc::free(*mem);
                return std::unexpected {inner.error()};
            }
            if (auto r = detail::build_mid_stub(*mem, fn, user, inner->original_entry()); !r) {
                inner->reset();
                Policies::alloc::free(*mem);
                return r;
            }
            inner_ = std::move(*inner);
            stub_  = *mem;
            return {};
        }

        inner_hook        inner_;
        alloc::allocation stub_ {};
        box               box_ {};
    };
} // namespace shng
