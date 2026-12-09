#pragma once

#include <cstddef>
#include <cstdint>

#include <array>
#include <atomic>
#include <expected>
#include <span>
#include <utility>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/policy/default_policies.hpp>

namespace shng {
    template<policy_pack P>
    class vmt_hook;

    namespace detail {
        /// Slots the ABI keeps before a vtable's address point: the complete-object locator
        /// under MSVC, offset-to-top and the type_info pointer under Itanium.
#ifdef _MSC_VER
        inline constexpr std::size_t k_vtable_prefix = 1;
#else
        inline constexpr std::size_t k_vtable_prefix = 2;
#endif

        /// Most vtable entries copy_vtable copies.
        inline constexpr std::size_t k_vtable_max_entries = 4096;

        /// Heap block holding a vtable copy. The `prefix + count` slots follow the header: first
        /// the prefix, then the entries, which an object's vptr points at once the copy is
        /// applied.
        struct vtable_block {
            std::atomic<std::size_t> refs;
            /// The vptr the copy was made from.
            void      **original;
            std::size_t prefix;
            /// Copied entries, not counting the prefix.
            std::size_t count;
        };

        /// Copies the vtable `object` points at into a block from shng::current_heap(), with a
        /// reference count of 1. Entries are counted while each one points into executable
        /// memory, up to k_vtable_max_entries. Fails with errc::invalid_argument for a null or
        /// misaligned object or vptr, an unreadable prefix or a table with no executable entry,
        /// and with errc::bad_allocation if the heap returns null.
        SHNG_API auto copy_vtable(void const *object) -> std::expected<vtable_block *, error>;
        SHNG_API void vtable_retain(vtable_block *block);
        /// Drops a reference and frees the block with the last one.
        SHNG_API void vtable_release(vtable_block *block);
        /// The copied entry `index`, or nullptr if the copy has no such entry.
        SHNG_API auto vtable_slot(vtable_block *block, std::size_t index) -> void **;

        /// Signature-independent part of vm_hook.
        class basic_vm_hook {
          public:
            basic_vm_hook()                                          = default;
            basic_vm_hook(const basic_vm_hook &)                     = delete;
            auto operator=(const basic_vm_hook &) -> basic_vm_hook & = delete;
            basic_vm_hook(basic_vm_hook &&other) noexcept
                : block_(std::exchange(other.block_, nullptr)),
                  index_(std::exchange(other.index_, 0)),
                  original_(std::exchange(other.original_, nullptr)),
                  destination_(std::exchange(other.destination_, nullptr)) {}
            auto operator=(basic_vm_hook &&other) noexcept -> basic_vm_hook & {
                if (this != &other) {
                    reset();
                    block_       = std::exchange(other.block_, nullptr);
                    index_       = std::exchange(other.index_, 0);
                    original_    = std::exchange(other.original_, nullptr);
                    destination_ = std::exchange(other.destination_, nullptr);
                }
                return *this;
            }
            ~basic_vm_hook() { reset(); }

            /// Index of the hooked entry.
            [[nodiscard]] auto index() const -> std::size_t { return index_; }
            /// True unless the hook is empty (default-constructed, moved from or reset).
            explicit operator bool() const { return block_ != nullptr; }

            /// Writes the original entry back into the copy if the slot still holds this hook's
            /// destination, then drops this hook's reference to the copy.
            void reset() {
                if (block_ == nullptr) {
                    return;
                }
                void *expected = destination_;
                std::atomic_ref<void *> {*vtable_slot(block_, index_)}.compare_exchange_strong(
                    expected,
                    original_,
                    std::memory_order_release,
                    std::memory_order_relaxed);
                vtable_release(std::exchange(block_, nullptr));
                index_       = 0;
                original_    = nullptr;
                destination_ = nullptr;
            }

          protected:
            [[nodiscard]] auto original_word() const -> void * { return original_; }
            [[nodiscard]] auto destination_word() const -> void * { return destination_; }

          private:
            template<policy_pack>
            friend class shng::vmt_hook;

            /// Takes a new reference to `block`.
            void init(vtable_block *block, std::size_t index, void *original, void *destination) {
                vtable_retain(block);
                block_       = block;
                index_       = index;
                original_    = original;
                destination_ = destination;
            }

            vtable_block *block_ {};
            std::size_t   index_ {};
            void         *original_ {};
            void         *destination_ {};
        };
    } // namespace detail

    /// One redirected entry of a vmt_hook's vtable copy. `Sig` is a free-function type taking
    /// the object pointer first, `R(S *, A...)`; on x86 under the MSVC ABI virtual functions are
    /// thiscall, so it must be `R __thiscall(S *, A...)`. MSVC rejects thiscall on free
    /// functions; there, `R __fastcall(S *, void *, A...)` stands in: fastcall also takes the
    /// object in ecx and pops the stack as thiscall does, and the unused second parameter is
    /// edx. Pass anything for it when calling original(). Under the MSVC ABI a method returning a
    /// class by value takes its hidden return pointer after `this`, which no free-function `Sig`
    /// expresses, so such methods are not supported.
    ///
    /// Move-only. Holds a reference to the vtable copy, so original() stays valid and reset()
    /// stays safe after the vmt_hook is gone. Destroying or resetting the hook writes the
    /// original entry back if the slot still holds this hook's destination; hooks stacked on
    /// one entry must be reset in reverse order.
    template<class Sig, policy_pack Policies = default_policies>
    class vm_hook;

// One specialization per calling convention keyword, as for inline_hook.
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define SHNG_DETAIL_VM_HOOK(CC)                                        \
    template<class R, class S, class... A, policy_pack P>              \
    class vm_hook<R CC(S *, A...), P> : public detail::basic_vm_hook { \
      public:                                                          \
        using sig_type = R CC(S *, A...);                              \
        using fn_type  = sig_type *;                                   \
        /** The entry this hook replaced; null for an empty hook. */   \
        [[nodiscard]] auto original() const -> fn_type {               \
            return reinterpret_cast<fn_type>(original_word());         \
        }                                                              \
        [[nodiscard]] auto destination() const -> fn_type {            \
            return reinterpret_cast<fn_type>(destination_word());      \
        }                                                              \
    };

// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#define SHNG_DETAIL_DEFAULT_CC
    SHNG_DETAIL_VM_HOOK(SHNG_DETAIL_DEFAULT_CC)
#ifdef SHNG_ARCH_X86
#    ifdef _MSC_VER
    SHNG_DETAIL_VM_HOOK(__stdcall)
    SHNG_DETAIL_VM_HOOK(__fastcall)
    SHNG_DETAIL_VM_HOOK(__vectorcall)
#        ifdef __clang__
    SHNG_DETAIL_VM_HOOK(__thiscall)
#        endif
#    else
    SHNG_DETAIL_VM_HOOK(__attribute__((stdcall)))
    SHNG_DETAIL_VM_HOOK(__attribute__((fastcall)))
#        ifdef __clang__
    SHNG_DETAIL_VM_HOOK(__attribute__((thiscall)))
    SHNG_DETAIL_VM_HOOK(__attribute__((vectorcall)))
#        endif
#    endif
#endif

#undef SHNG_DETAIL_VM_HOOK
#undef SHNG_DETAIL_DEFAULT_CC

    /// Hooks virtual calls on chosen objects by pointing their vptr at a heap copy of the
    /// vtable whose entries can be redirected one by one with hook_method. No code is patched
    /// and no thread is frozen: the vptr and the entries are swapped with atomic stores.
    ///
    /// The copy includes the ABI prefix before the address point (see detail::k_vtable_prefix),
    /// so typeid and dynamic_cast keep working on a hooked object. Under the Itanium ABI the
    /// virtual-base and vcall offsets that classes with virtual bases keep before offset-to-top
    /// are not copied, so such objects must not be hooked.
    ///
    /// The entry count is a guess: entries are counted while they point into executable memory.
    /// In a target built without RTTI under the MSVC ABI (/GR-), vtables have no locator slot
    /// and may sit back to back, so the count can run into the next vtable and hook_method
    /// accepts indices past the real end.
    ///
    /// Call remove() before an applied object is destroyed or its storage freed. remove and the
    /// destructor read and may write the object's vptr; a destructor does not reliably reset the
    /// vptr first (a defaulted one may compile to a bare return), so a freed object would be
    /// written to. Move-only; destroying the hook removes it from every applied object.
    ///
    /// When several vmt_hooks are applied to one object, remove or destroy them in the reverse
    /// order of apply. Otherwise a later remove can point the object back at a copy whose hook
    /// is already gone, and that copy has been freed.
    ///
    /// A vmt_hook is not thread-safe itself, and reset, remove and destruction are not
    /// synchronized with other threads calling through an applied object: a thread that has
    /// loaded the copy's address from the vptr can still read the copy after it is freed. Keep
    /// the vmt_hook alive while such calls may be in flight.
    ///
    /// Only calls dispatched through the vtable are hooked. Calls the compiler devirtualizes,
    /// as it may for classes with internal linkage, final classes or objects of known dynamic
    /// type, bypass the hook.
    template<policy_pack Policies = default_policies>
    class vmt_hook {
      public:
        /// Objects one hook can be applied to at once.
        static constexpr std::size_t capacity = 16;

        vmt_hook()                                     = default;
        vmt_hook(const vmt_hook &)                     = delete;
        auto operator=(const vmt_hook &) -> vmt_hook & = delete;
        vmt_hook(vmt_hook &&other) noexcept
            : block_(std::exchange(other.block_, nullptr)),
              objects_(other.objects_),
              count_(std::exchange(other.count_, 0)) {}
        auto operator=(vmt_hook &&other) noexcept -> vmt_hook & {
            if (this != &other) {
                reset();
                block_   = std::exchange(other.block_, nullptr);
                objects_ = other.objects_;
                count_   = std::exchange(other.count_, 0);
            }
            return *this;
        }
        ~vmt_hook() { reset(); }

        /// Copies the vtable `object` points at, without applying it to anything. Fails as
        /// detail::copy_vtable does.
        [[nodiscard]] static auto create(void *object) -> std::expected<vmt_hook, error> {
            auto block = detail::copy_vtable(object);
            if (!block) {
                return std::unexpected {block.error()};
            }
            vmt_hook out;
            out.block_ = *block;
            return out;
        }

        /// Points entry `index` of the copy at `destination`, which takes effect at once for
        /// every applied object. Fails with errc::invalid_argument for an empty hook, a null
        /// destination or an index past the copied entries.
        template<class Sig>
        [[nodiscard]] auto hook_method(std::size_t index, Sig *destination)
            -> std::expected<vm_hook<Sig, Policies>, error> {
            if (block_ == nullptr || destination == nullptr) {
                return make_error(errc::invalid_argument);
            }
            void **slot = detail::vtable_slot(block_, index);
            if (slot == nullptr) {
                return make_error(errc::invalid_argument);
            }
            void *dest = reinterpret_cast<void *>(destination);
            void *orig = std::atomic_ref<void *> {*slot}.exchange(dest, std::memory_order_acq_rel);
            vm_hook<Sig, Policies> out;
            static_cast<detail::basic_vm_hook &>(out).init(block_, index, orig, dest);
            return out;
        }

        /// Points the vptr of `object` at the copy and reports it to Policies::observer as a
        /// patch_kind::vmt_slot patch at the vptr. Fails with errc::invalid_argument for an empty
        /// hook, a null object, an object whose vptr is not the one the copy was made from or
        /// when `capacity` objects are applied, and with errc::already_enabled if `object` is
        /// applied already.
        [[nodiscard]] auto apply(void *object) -> std::expected<void, error> {
            const auto address = reinterpret_cast<std::uintptr_t>(object);
            if (block_ == nullptr || object == nullptr) {
                return make_error(errc::invalid_argument, address);
            }
            for (std::size_t i = 0; i < count_; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (objects_[i] == object) {
                    return make_error(errc::already_enabled, address);
                }
            }
            if (count_ == capacity) {
                return make_error(errc::invalid_argument, address);
            }
            void *original = static_cast<void *>(block_->original);
            void *copy     = static_cast<void *>(detail::vtable_slot(block_, 0));
            void *expected = original;
            if (!vptr_of(object).compare_exchange_strong(expected,
                                                         copy,
                                                         std::memory_order_release,
                                                         std::memory_order_relaxed)) {
                return make_error(errc::invalid_argument, address);
            }
            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            objects_[count_++] = object;
            Policies::observer::on_patch(address,
                                         bytes(original),
                                         bytes(copy),
                                         patch_kind::vmt_slot);
            return {};
        }

        /// Takes `object` off the applied list and, if its vptr still points at the copy, points
        /// it back at the original vtable. Does nothing for an object that is not applied.
        void remove(void *object) {
            for (std::size_t i = 0; i < count_; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (objects_[i] == object) {
                    restore(object);
                    objects_[i] = objects_[--count_];
                    return;
                }
            }
        }

        /// Removes the hook from every applied object and drops this hook's reference to the
        /// copy, leaving an empty hook. vm_hooks made by it keep the copy alive.
        void reset() {
            while (count_ > 0) {
                restore(objects_[--count_]);
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
            if (block_ != nullptr) {
                detail::vtable_release(std::exchange(block_, nullptr));
            }
        }

        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return block_ != nullptr; }

      private:
        static auto vptr_of(void *object) -> std::atomic_ref<void *> {
            return std::atomic_ref<void *> {*static_cast<void **>(object)};
        }

        static auto bytes(void *const &word) -> std::span<const std::uint8_t> {
            return {reinterpret_cast<const std::uint8_t *>(&word), sizeof(word)};
        }

        void restore(void *object) {
            void *original = static_cast<void *>(block_->original);
            void *expected = static_cast<void *>(detail::vtable_slot(block_, 0));
            if (vptr_of(object).compare_exchange_strong(expected,
                                                        original,
                                                        std::memory_order_release,
                                                        std::memory_order_relaxed)) {
                Policies::observer::on_unpatch(reinterpret_cast<std::uintptr_t>(object),
                                               bytes(original),
                                               patch_kind::vmt_slot);
            }
        }

        detail::vtable_block        *block_ {};
        std::array<void *, capacity> objects_ {};
        std::size_t                  count_ {};
    };
} // namespace shng
