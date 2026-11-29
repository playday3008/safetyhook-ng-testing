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
#include <safetyhook-ng/policy/default_policies.hpp>

/// Calling convention the mid-hook stub calls its callback with: cdecl on x86, so a build whose
/// default convention differs (/Gz, /Gr, /Gv, -mregparm) still matches the stub. Empty on x64.
#ifdef SHNG_ARCH_X86
#    ifdef _MSC_VER
#        define SHNG_MID_CC __cdecl
#    else
#        define SHNG_MID_CC __attribute__((cdecl))
#    endif
#else
#    define SHNG_MID_CC
#endif

namespace shng {
    /// Mid-hook callback.
    using mid_fn = void (*)(context &);
    /// Mid-hook callback with the user pointer given to mid_hook::create.
    using mid_user_fn = void(SHNG_MID_CC *)(context &, void *user);

    namespace detail {
        /// Copies the native mid-hook stub to `stub.write`, patches its callback, user and resume
        /// slots there and flushes the instruction cache at `stub.exec`. Fails with
        /// errc::not_enough_space if `stub` is smaller than the stub, and with
        /// errc::invalid_argument for a null allocation, callback or resume address.
        SHNG_API auto build_mid_stub(const alloc::allocation &stub,
                                     mid_user_fn              fn,
                                     void                    *user,
                                     std::uintptr_t           resume) -> std::expected<void, error>;

        /// Bytes allocated for a stub; at least the largest native stub (SysV x64, 574 bytes).
        inline constexpr std::size_t k_mid_stub_alloc = 576;
    } // namespace detail

    /// Diverts execution at an arbitrary instruction into a callback that sees, and may change,
    /// the registers (see shng::context for the fields and the resume rules), then resumes at the
    /// relocated original instructions or wherever the callback redirected to.
    ///
    /// The target is overwritten with an inline-hook jump (5 bytes for rel32, 14 for the x64
    /// absolute form) that must be covered by whole instructions before the function ends, as
    /// for inline_hook. The stub saves and restores the general-purpose registers, flags and
    /// xmm0-xmm15 (xmm0-xmm7 on x86). It does not save the upper halves of YMM/ZMM registers,
    /// xmm16-xmm31, the AVX-512 mask registers, MXCSR or the x87 state, so a callback that
    /// changes any of them changes them for the hooked code too. The direction flag is clear
    /// during the callback and restored afterwards.
    ///
    /// The Win64 stub has no unwind information: stack walks through the callback stop at the
    /// stub, and an exception (SEH or C++) must not propagate out of the callback.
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

        /// Allocates the stub where `form` reaches it, creates the disabled inner hook to it and
        /// builds the stub to resume through the inner hook's trampoline. Leaves nothing behind
        /// on failure.
        auto install(jump_form      form,
                     std::uintptr_t target,
                     mid_user_fn    fn,
                     void          *user,
                     const options &o) -> std::expected<void, error> {
            const auto a = detail::analyze_inline(target, form);
            if (!a) {
                return std::unexpected {a.error()};
            }
            const auto mem =
                Policies::alloc::allocate(detail::k_mid_stub_alloc, a->trampoline_range, o);
            if (!mem) {
                return std::unexpected {mem.error()};
            }
            auto inner = inner_hook::create_form(form, target, mem->exec, o);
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
