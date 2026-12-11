#include <cstddef>
#include <cstdint>
#include <cstring>

#include <atomic>
#include <bit>
#include <expected>
#include <span>

#ifdef _MSC_VER
#    include <intrin.h>
#endif

#include <shng/config.hpp>
#include <shng/detail/freeze_lock.hpp>
#include <shng/detail/slot.hpp>
#include <shng/error.hpp>
#include <shng/os.hpp>

#if defined(SHNG_OS_WINDOWS) && defined(SHNG_ARCH_ARM64)
#    include <shng/options.hpp>
#    include <shng/policy/threads.hpp>

#    include "policy/windows/suspend_all.hpp"
#endif

namespace shng::detail {
    namespace {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64) || \
    (defined(SHNG_OS_WINDOWS) && defined(SHNG_ARCH_ARM64))
        constexpr bool k_misaligned_word32 = true;
#else
        constexpr bool k_misaligned_word32 = false;
#endif

        /// Holds the freeze lock if it could be taken within the timeout.
        class lock_guard {
          public:
            explicit lock_guard(std::uint32_t timeout_ms)
                : owned_(freeze_lock_try_acquire(timeout_ms)) {}
            ~lock_guard() {
                if (owned_) {
                    freeze_lock_release();
                }
            }
            lock_guard(const lock_guard &)                     = delete;
            auto operator=(const lock_guard &) -> lock_guard & = delete;
            lock_guard(lock_guard &&)                          = delete;
            auto operator=(lock_guard &&) -> lock_guard &      = delete;

            [[nodiscard]] auto owned() const -> bool { return owned_; }

          private:
            bool owned_;
        };

        /// Protection shared by every page of [slot, slot + size), and the union of them.
        struct word_access {
            os::access all;
            os::access any;
        };

        /// Fails with errc::invalid_argument if any byte of the word is in a free region. A
        /// misaligned word can straddle two pages, so the region of its last byte is checked too.
        auto query_word(std::uintptr_t slot, std::size_t size)
            -> std::expected<word_access, error> {
            const auto first = os::query(slot);
            if (!first) {
                return std::unexpected {first.error()};
            }
            if (first->free) {
                return make_error(errc::invalid_argument, slot);
            }
            word_access          out {.all = first->prot, .any = first->prot};
            const std::uintptr_t last = slot + size - 1;
            if (last - first->base >= first->size) {
                const auto second = os::query(last);
                if (!second) {
                    return std::unexpected {second.error()};
                }
                if (second->free) {
                    return make_error(errc::invalid_argument, slot);
                }
                out.all = out.all & second->prot;
                out.any = out.any | second->prot;
            }
            return out;
        }

        auto load32(std::uintptr_t address) -> std::uint32_t {
            return std::atomic_ref<std::uint32_t> {*reinterpret_cast<std::uint32_t *>(address)}
                .load(std::memory_order_acquire);
        }

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
        constexpr std::uintptr_t k_cache_line = 64;

        /// Reads a 4-byte word that is not 4-byte aligned without tearing.
        auto load32_misaligned(std::uintptr_t slot) -> std::uint32_t {
            if (slot / k_cache_line == (slot + 3) / k_cache_line) {
                // x86 performs a load that stays within one cache line atomically at any
                // alignment (Intel SDM vol. 3A 9.1.1, AMD APM vol. 2 7.3.2).
#    ifdef _MSC_VER
                const auto value = static_cast<std::uint32_t>(
                    __iso_volatile_load32(reinterpret_cast<const volatile __int32 *>(slot)));
                std::atomic_thread_fence(std::memory_order_acquire);
                return value;
#    else
                return __atomic_load_n(reinterpret_cast<const std::uint32_t *>(slot),
                                       __ATOMIC_ACQUIRE);
#    endif
            }
            // Across a line the hardware makes no such promise, and a locked read would need
            // write access. The word straddles two aligned words; if the first reads the same
            // before and after the second, the pair is what memory held when the second was
            // read. Only an A-B-A change of the first word within these three loads could defeat
            // that, and slot words change only through hook install and reset.
            const std::uintptr_t lo    = slot & ~std::uintptr_t {3};
            const unsigned       shift = static_cast<unsigned>(slot - lo) * 8U;
            for (;;) {
                const std::uint32_t a = load32(lo);
                const std::uint32_t b = load32(lo + 4);
                if (load32(lo) == a) {
                    return (a >> shift) | (b << (32U - shift));
                }
            }
        }

        /// Locked compare-exchange on a 4-byte word that is not 4-byte aligned. x86 performs
        /// `lock cmpxchg` atomically at any alignment; across a cache line it is a split lock,
        /// which stalls the whole memory bus and which a Linux kernel booted with
        /// split_lock_detect=fatal answers with SIGBUS. Slots are swapped only on install and
        /// reset, so the cost is paid there and never on a call through the slot.
        auto cas32_misaligned(std::uintptr_t slot, std::uint32_t expected, std::uint32_t desired)
            -> bool {
#    ifdef _MSC_VER
            // NOLINTNEXTLINE(google-runtime-int): the intrinsic's type, 32 bits on Windows.
            using word = long;
            const word previous =
                _InterlockedCompareExchange(reinterpret_cast<volatile word *>(slot),
                                            std::bit_cast<word>(desired),
                                            std::bit_cast<word>(expected));
            return std::bit_cast<std::uint32_t>(previous) == expected;
#    else
            return __atomic_compare_exchange_n(reinterpret_cast<std::uint32_t *>(slot),
                                               &expected,
                                               desired,
                                               false,
                                               __ATOMIC_RELEASE,
                                               __ATOMIC_RELAXED);
#    endif
        }
#endif

#if defined(SHNG_OS_WINDOWS) && defined(SHNG_ARCH_ARM64)
        /// One unaligned load of a 4-byte word that is not 4-byte aligned. Windows runs user code
        /// with unaligned access to normal memory allowed.
        auto load32_misaligned(std::uintptr_t slot) -> std::uint32_t {
            const auto value = static_cast<std::uint32_t>(
                __iso_volatile_load32(reinterpret_cast<const volatile __int32 *>(slot)));
            std::atomic_thread_fence(std::memory_order_acquire);
            return value;
        }

        /// Compares and writes a 4-byte word that is not 4-byte aligned with every other thread
        /// of the process suspended. A thread stops between instructions, so one that reads the
        /// word with one load sees it either before or after.
        auto cas32_misaligned(std::uintptr_t slot,
                              std::uint32_t  expected,
                              std::uint32_t  desired,
                              const slot_io &io) -> std::expected<bool, error> {
            options o;
            o.lock_timeout_ms   = io.lock_timeout_ms;
            o.freeze_timeout_ms = io.freeze_timeout_ms;
            bool       swapped  = false;
            const auto frozen   = win_suspend_all_visit(
                CONTEXT_CONTROL,
                [&](std::span<frozen_thread> /*threads*/) -> std::expected<void, error> {
                    std::uint32_t now = 0;
                    std::memcpy(&now, reinterpret_cast<const void *>(slot), sizeof(now));
                    if (now == expected) {
                        std::memcpy(reinterpret_cast<void *>(slot), &desired, sizeof(desired));
                        swapped = true;
                    }
                    return {};
                },
                o,
                threads::enumerator::nt_get_next_thread);
            if (!frozen) {
                return std::unexpected {frozen.error()};
            }
            return swapped;
        }
#endif

        /// `AnyAlignment` is set only for 4-byte words; pointer slots always need natural
        /// alignment, including on x86 where they are 4 bytes too.
        template<class T, bool AnyAlignment>
        auto cas(std::uintptr_t slot, T expected, T desired, const slot_io &io)
            -> std::expected<bool, error> {
            const bool aligned       = slot % std::atomic_ref<T>::required_alignment == 0;
            const bool misaligned_ok = AnyAlignment && k_misaligned_word32 && !aligned;
            if (slot == 0 || (!aligned && !misaligned_ok)) {
                return make_error(errc::invalid_argument, slot);
            }
            // Protection is per page and the memory policies keep no count, so without the lock
            // a second writer on the page could record the first one's temporary protection as
            // the page's own and restore that, or have its exchange run after the first restored.
            const lock_guard lock {io.lock_timeout_ms};
            if (!lock.owned()) {
                return make_error(errc::thread_freeze_failed, slot);
            }
            const auto prot = query_word(slot, sizeof(T));
            if (!prot) {
                return std::unexpected {prot.error()};
            }
            // Write is added to the current protection rather than replacing it, so a slot that
            // shares a page with code never loses execute while it is written.
            const auto token =
                io.protect(slot, sizeof(T), prot->any | os::access::read | os::access::write);
            if (!token) {
                return std::unexpected {token.error()};
            }
            std::expected<bool, error> swapped = false;
            if (aligned) {
                swapped = std::atomic_ref<T> {*reinterpret_cast<T *>(slot)}.compare_exchange_strong(
                    expected,
                    desired,
                    std::memory_order_release,
                    std::memory_order_relaxed);
            } else {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
                swapped = cas32_misaligned(slot,
                                           static_cast<std::uint32_t>(expected),
                                           static_cast<std::uint32_t>(desired));
#elif defined(SHNG_OS_WINDOWS) && defined(SHNG_ARCH_ARM64)
                swapped = cas32_misaligned(slot,
                                           static_cast<std::uint32_t>(expected),
                                           static_cast<std::uint32_t>(desired),
                                           io);
#endif
            }
            io.restore(*token);
            return swapped;
        }
    } // namespace

    auto slot_load(std::uintptr_t slot, std::size_t width) -> std::expected<std::uintptr_t, error> {
        if (slot == 0 || (width != sizeof(std::uint32_t) && width != sizeof(std::uintptr_t))) {
            return make_error(errc::invalid_argument, slot);
        }
        const bool aligned       = slot % width == 0;
        const bool misaligned_ok = k_misaligned_word32 && width == sizeof(std::uint32_t);
        if (!aligned && !misaligned_ok) {
            return make_error(errc::invalid_argument, slot);
        }
        const auto prot = query_word(slot, width);
        if (!prot) {
            return std::unexpected {prot.error()};
        }
        if (!os::has(prot->all, os::access::read)) {
            return make_error(errc::invalid_argument, slot);
        }
        if (width == sizeof(std::uint32_t)) {
#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64) || \
    (defined(SHNG_OS_WINDOWS) && defined(SHNG_ARCH_ARM64))
            if (!aligned) {
                return load32_misaligned(slot);
            }
#endif
            return load32(slot);
        }
        return std::atomic_ref<std::uintptr_t> {*reinterpret_cast<std::uintptr_t *>(slot)}.load(
            std::memory_order_acquire);
    }

    auto slot_cas(std::uintptr_t slot,
                  std::uintptr_t expected,
                  std::uintptr_t desired,
                  const slot_io &io) -> std::expected<bool, error> {
        return cas<std::uintptr_t, false>(slot, expected, desired, io);
    }

    auto slot_cas32(std::uintptr_t slot,
                    std::uint32_t  expected,
                    std::uint32_t  desired,
                    const slot_io &io) -> std::expected<bool, error> {
        return cas<std::uint32_t, true>(slot, expected, desired, io);
    }
} // namespace shng::detail
