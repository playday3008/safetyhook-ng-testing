#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <atomic>
#include <expected>
#include <linux/hw_breakpoint.h>
#include <linux/perf_event.h>
#include <memory>
#include <new>
#include <optional>
#include <pthread.h>
#include <sched.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <utility>

#include <shng/config.hpp>
#include <shng/detail/breakpoint.hpp>
#include <shng/error.hpp>
#include <shng/heap.hpp>

#include "os/posix/breakpoint_signal.hpp"
#include "os/posix/pid.hpp"
#include "policy/posix/signal_freeze.hpp"

#ifdef SHNG_HAS_HARDWARE_BREAKPOINTS
namespace shng::detail::bp {
    /// The events of one armed hardware breakpoint: for each thread hw_arm() listed, the
    /// descriptor of the event it opened for that thread, or k_none or k_unarmed.
    struct hw_events {
        std::array<int, k_max_hw_threads>   fd {};
        std::array<pid_t, k_max_hw_threads> tid {};
        std::size_t                         count {};
    };

    namespace {
        /// The si_code of a perf event's SIGTRAP (Linux 5.13). musl does not define it, nor
        /// does glibc before 2.43.
        constexpr int k_trap_perf = 6;
        /// TRAP_PERF_FLAG_ASYNC in the kernel's si_perf_flags (Linux 5.19): the thread had
        /// SIGTRAP blocked at the hit, so the signal waited.
        constexpr std::uint32_t k_trap_perf_async = 1;
        /// Mixed into the sig_data of the library's events, so that a perf SIGTRAP is known to
        /// be a hook's without anything but its siginfo, however late it comes.
        constexpr std::uint64_t k_tag = 0x5348'4E47'4857'4250ULL;

        // si_perf_data is a long, which is as wide as an address on every Linux ABI built.
        // NOLINTNEXTLINE(google-runtime-int)
        static_assert(sizeof(long) == sizeof(std::uintptr_t));

        /// The sig_data of the events of a hook at `address`, as si_perf_data returns it: a
        /// 32-bit process (a compat one included) gets only the low half of the attribute.
        auto sig_data_of(std::uintptr_t address) -> std::uintptr_t {
            return address ^ static_cast<std::uintptr_t>(k_tag);
        }

#    ifdef SHNG_ARCH_X86
        /// The bp_len values an x86 execute breakpoint may need. The kernel requires its own
        /// sizeof(long): 8 under an x86-64 kernel, the usual home of a 32-bit process, and 4
        /// under an i386 kernel. A process cannot read that from its own long, nor reliably
        /// from uname (a linux32 personality reports i686 on x86-64), so each is tried in turn.
        constexpr std::array<std::uint64_t, 2> k_lengths {HW_BREAKPOINT_LEN_8, HW_BREAKPOINT_LEN_4};
        /// Index into k_lengths of the length the kernel took last.
        constinit std::atomic<std::size_t> g_length {0};
#    endif

        /// The bp_len of an execute breakpoint for `r` but on x86: ARM32 kernels and arm64
        /// kernels running an AArch32 process want the instruction's length (2 for any Thumb
        /// instruction, whose first halfword it matches); the rest the kernel's sizeof(long),
        /// which is the process's (arm64 narrows it to the 4 of an A64 instruction itself).
        [[maybe_unused]] auto length_of([[maybe_unused]] const record &r) -> std::uint64_t {
#    ifdef SHNG_ARCH_ARM32
            return r.thumb ? HW_BREAKPOINT_LEN_2 : HW_BREAKPOINT_LEN_4;
#    else
            // The kernel's own type for the length.
            // NOLINTNEXTLINE(google-runtime-int)
            return sizeof(long);
#    endif
        }

        /// The event that arms the breakpoint of `r` on one thread, and every thread that thread
        /// creates from then on (inherit with inherit_thread, so not into another process),
        /// with a synchronous SIGTRAP on every hit (sigtrap, a sampling period of 1); removed
        /// on exec, as sigtrap requires. User mode only, as perf_event_paranoid 2 requires
        /// without CAP_PERFMON.
        auto attr_of(const record &r) -> perf_event_attr {
            perf_event_attr attr {};
            attr.type           = PERF_TYPE_BREAKPOINT;
            attr.size           = sizeof(attr);
            attr.bp_type        = HW_BREAKPOINT_X;
            attr.bp_addr        = r.trap_address;
            attr.bp_len         = length_of(r);
            attr.sample_period  = 1;
            attr.exclude_kernel = 1;
            attr.exclude_hv     = 1;
            attr.inherit        = 1;
            attr.inherit_thread = 1;
            attr.remove_on_exec = 1;
            attr.sigtrap        = 1;
            attr.sig_data       = sig_data_of(r.trap_address);
            return attr;
        }

        /// perf_event_open of `attr` for thread `tid`: the descriptor, or -errno.
        auto open_event(perf_event_attr &attr, pid_t tid) -> int {
            for (;;) {
                const auto fd =
                    syscall(SYS_perf_event_open, &attr, tid, -1, -1, PERF_FLAG_FD_CLOEXEC);
                if (fd >= 0) {
                    return static_cast<int>(fd);
                }
                // Interrupted while waiting for the thread's exec lock.
                if (errno != EINTR) {
                    return -errno;
                }
            }
        }

        /// Opens the event of `attr` for thread `tid`, settling bp_len on x86.
        auto open_on(perf_event_attr &attr, pid_t tid) -> int {
#    ifdef SHNG_ARCH_X86
            const std::size_t first = g_length.load(std::memory_order_relaxed);
            int               fd    = -EINVAL;
            for (std::size_t n = 0; n < k_lengths.size() && fd == -EINVAL; ++n) {
                const std::size_t i = (first + n) % k_lengths.size();
                // Index bounded by the modulo.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                attr.bp_len = k_lengths[i];
                fd          = open_event(attr, tid);
                if (fd >= 0) {
                    g_length.store(i, std::memory_order_relaxed);
                }
            }
            return fd;
#    else
            return open_event(attr, tid);
#    endif
        }

        /// The error for perf_event_open's errno `e`.
        auto refused(int e, std::uintptr_t address) -> std::unexpected<error> {
            const auto code = static_cast<std::uint32_t>(e);
            switch (e) {
                // Every debug register of the thread is taken (an ARM32 kernel without support
                // for the CPU's debug architecture has none); or no descriptor is left.
                case ENOSPC:
                case EMFILE:
                case ENFILE:
                    return make_error(errc::not_enough_space, address, code);
                case ENOMEM:
                    return make_error(errc::bad_allocation, address, code);
                // EINVAL (or E2BIG): a kernel before 5.13, which has no sigtrap; ENOENT,
                // EOPNOTSUPP, ENODEV: no perf execute breakpoints on this kernel or CPU (ENOENT
                // also when the kernel's breakpoint bookkeeping failed at boot); ENOSYS:
                // an emulator without perf_event_open (qemu-user); EACCES, EPERM:
                // perf_event_paranoid, a security module or a seccomp filter.
                default:
                    return make_error(errc::not_supported, address, code);
            }
        }

        /// Listings hw_arm() makes at most, after the first, while threads keep appearing or
        /// exiting.
        constexpr std::size_t k_max_passes = 64;

        /// An entry in hw_events::fd that holds no descriptor: a thread that was gone when it
        /// was to be armed, or that is taken to have inherited the event.
        constexpr int k_none = -1;
        /// An entry for a thread the first listing found, before anything was armed, that is
        /// not armed yet. Such a thread cannot have inherited the event.
        constexpr int k_unarmed = -2;

        /// The entry of thread `tid` in `ev`, or null.
        auto entry_of(hw_events &ev, pid_t tid) -> int * {
            for (std::size_t i = 0; i < ev.count; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (ev.tid[i] == tid) {
                    return &ev.fd[i];
                }
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
            return nullptr;
        }

        /// Adds an entry for thread `tid` holding `fd`; null if `ev` is full.
        auto add_entry(hw_events &ev, pid_t tid, int fd) -> int * {
            if (ev.count == k_max_hw_threads) {
                return nullptr;
            }
            // Index bounded by the capacity guard above.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            ev.tid[ev.count] = tid;
            ev.fd[ev.count]  = fd;
            return &ev.fd[ev.count++];
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }

        /// The events hw_arm() opens: `inheriting` for a thread of the first listing, `own`
        /// (not inherited) for one created since.
        struct attrs {
            perf_event_attr inheriting;
            perf_event_attr own;
        };

        /// One step of hw_arm()'s later listings, for thread `tid`: arms it unless it has been
        /// dealt with, and sets `changed` if it opened an event or found the thread gone.
        auto arm_thread(const record &r, hw_events &ev, attrs &a, pid_t tid, bool &changed)
            -> std::expected<void, error> {
            int *entry = entry_of(ev, tid);
            if (entry != nullptr && *entry != k_unarmed) {
                return {};
            }
            const bool listed_first = entry != nullptr;
            if (entry == nullptr) {
                entry = add_entry(ev, tid, k_none);
                if (entry == nullptr) {
                    return make_error(errc::not_enough_space, r.trap_address);
                }
            }
            const int fd = open_on(listed_first ? a.inheriting : a.own, tid);
            if (fd >= 0) {
                *entry  = fd;
                changed = true;
            } else if (fd == -ESRCH) {
                // Gone since it was listed, possibly after creating a thread that did not
                // inherit the event.
                *entry  = k_none;
                changed = true;
            } else if (fd == -ENOSPC && !listed_first) {
                // Inherited; see hw_arm().
                *entry = k_none;
            } else {
                return refused(-fd, r.trap_address);
            }
            return {};
        }

        /// The tables of every armed hardware breakpoint, so that a child of fork() can close
        /// its copies of their descriptors. Touched only under g_tables_lock.
        // NOLINTNEXTLINE(cppcoreguidelines-avoid-non-const-global-variables)
        constinit std::array<hw_events *, k_max_breakpoints> g_tables {};
        /// Held while a table is armed, disarmed, or registered here, and across fork() (taken
        /// by the forking thread in the atfork prepare handler), so the child never sees a
        /// table half done. hw_arm() holds it for all its listings.
        constinit std::atomic_flag g_tables_lock {};
        /// Whether the atfork handlers are registered: k_atfork_none, then the pid of the
        /// process one of whose threads is registering them, then k_atfork_done for good. A
        /// child of fork() that inherits its parent's pid here takes it as none: the
        /// registering thread is not in the child. Not under g_tables_lock: pthread_atfork takes
        /// libc's own atfork lock, which musl holds while it runs the prepare handlers, one of
        /// which takes g_tables_lock.
        constexpr pid_t              k_atfork_none = 0;
        constexpr pid_t              k_atfork_done = -1;
        constinit std::atomic<pid_t> g_atfork {k_atfork_none};

        void lock_tables() {
            while (g_tables_lock.test_and_set(std::memory_order_acquire)) {
                sched_yield();
            }
        }

        void unlock_tables() {
            g_tables_lock.clear(std::memory_order_release);
        }

        class tables_lock {
          public:
            tables_lock() { lock_tables(); }
            tables_lock(const tables_lock &)                     = delete;
            auto operator=(const tables_lock &) -> tables_lock & = delete;
            tables_lock(tables_lock &&)                          = delete;
            auto operator=(tables_lock &&) -> tables_lock &      = delete;
            ~tables_lock() { unlock_tables(); }
        };

        /// Closes the descriptors `ev` holds and marks them closed.
        void close_events(hw_events &ev) {
            // Closing an event also removes the copies the threads it was armed on passed to
            // the threads they created. Not retried on EINTR: Linux releases the descriptor
            // anyway.
            for (std::size_t i = 0; i < ev.count; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (ev.fd[i] >= 0) {
                    ::close(ev.fd[i]);
                    ev.fd[i] = k_none;
                }
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
        }

        /// In the child of fork(), which got a copy of every descriptor but none of the events
        /// (they are not inherited across processes): closes the copies, which would otherwise
        /// keep the parent's events alive, and its debug registers taken, after the parent
        /// disarmed them. The hooks in the child then hold no event; disarming them there
        /// closes nothing. Only close(), which is async-signal-safe; the lock is the forking
        /// thread's own, taken in prepare.
        void after_fork_in_child() {
            // Running at all, the handlers are registered, whatever the child inherited.
            g_atfork.store(k_atfork_done, std::memory_order_release);
            for (hw_events *ev : g_tables) {
                if (ev != nullptr) {
                    close_events(*ev);
                }
            }
            unlock_tables();
        }

        /// Registers the atfork handlers once, without g_tables_lock held. Fails with the error
        /// of pthread_atfork, after which a later call tries again.
        auto ensure_atfork(std::uintptr_t address) -> std::expected<void, error> {
            for (;;) {
                pid_t state = g_atfork.load(std::memory_order_acquire);
                if (state == k_atfork_done) {
                    return {};
                }
                const pid_t self = posix::self_pid();
                if (state == self) {
                    sched_yield();
                    continue;
                }
                if (g_atfork.compare_exchange_weak(state,
                                                   self,
                                                   std::memory_order_acquire,
                                                   std::memory_order_relaxed)) {
                    break;
                }
            }
            if (const int e = pthread_atfork(&lock_tables, &unlock_tables, &after_fork_in_child);
                e != 0) {
                g_atfork.store(k_atfork_none, std::memory_order_release);
                return make_error(e == ENOMEM ? errc::bad_allocation : errc::not_supported,
                                  address,
                                  static_cast<std::uint32_t>(e));
            }
            g_atfork.store(k_atfork_done, std::memory_order_release);
            return {};
        }

        /// Enters `ev` into g_tables; under g_tables_lock. A slot is always free: each record
        /// has at most one table and the registry holds at most k_max_breakpoints records.
        void enter_table(hw_events *ev) {
            for (hw_events *&slot : g_tables) {
                if (slot == nullptr) {
                    slot = ev;
                    return;
                }
            }
        }

        /// Closes what `r` holds and takes its table out of g_tables; under g_tables_lock.
        /// Returns the table, which the caller frees once the lock is released.
        auto leave_table(record &r) -> hw_events * {
            hw_events *ev = std::exchange(r.events, nullptr);
            if (ev == nullptr) {
                return nullptr;
            }
            close_events(*ev);
            for (hw_events *&slot : g_tables) {
                if (slot == ev) {
                    slot = nullptr;
                }
            }
            return ev;
        }

        void free_table(hw_events *ev) {
            if (ev != nullptr) {
                std::destroy_at(ev);
                current_heap().deallocate(ev, sizeof(hw_events), alignof(hw_events));
            }
        }

        /// hw_arm() under g_tables_lock, with the table allocated and entered.
        auto arm_locked(record &r, hw_events &ev) -> std::expected<void, error>;
    } // namespace

    // Threads are listed as the signal freeze lists them: once before anything is armed, then
    // again, arming each thread not armed yet, until a complete listing arms nobody and finds
    // nobody gone before it could be armed, or k_max_passes listings were made.
    //
    // A thread of the first listing gets an event the threads it creates inherit, and existed
    // before any event did, so it has not inherited one: ENOSPC there fails the arming. Every
    // thread it creates once it is armed inherits the event, and so on down. That is the whole
    // guarantee: the threads that exist when the arming starts, and every thread they create
    // from when they are armed.
    //
    // A thread created since the first listing may have inherited the event or not, by whether
    // its creator was armed when it created it, and nothing tells which. Such a thread is armed
    // with an event of its own that is not inherited: if it had inherited one, it uses a second
    // debug register while it lives (it takes one signal per hit all the same, as a pending
    // SIGTRAP absorbs the second), and that second copy never passes to the threads it creates,
    // where copies would add up from generation to generation; if it had not, the threads it
    // creates do not trap. Where the second copy does not fit (ENOSPC), the thread is taken to
    // have inherited the event: its creator had room for it, and a new thread starts with its
    // creator's events. A thread whose creator was not armed yet and that is gone before a
    // listing arms it, or is not listed before the listings end (because threads kept appearing
    // for k_max_passes listings, or because its creation in the kernel straddled its creator's
    // arming and the last listing), does not trap.
    auto hw_arm(record &r, const options & /*o*/) -> std::expected<void, error> {
        if (r.events != nullptr) {
            return {};
        }
        if (auto registered = ensure_atfork(r.trap_address); !registered) {
            return registered;
        }
        // Allocated before the lock: the heap is the application's.
        // NOLINTNEXTLINE(misc-const-correctness)
        void *space = current_heap().allocate(sizeof(hw_events), alignof(hw_events));
        if (space == nullptr) {
            return make_error(errc::bad_allocation, r.trap_address);
        }
        // Owned by the record until hw_disarm().
        // NOLINTNEXTLINE(cppcoreguidelines-owning-memory)
        auto                      *ev = ::new (space) hw_events {};
        std::expected<void, error> result {};
        hw_events                 *failed = nullptr;
        {
            const tables_lock lock;
            r.events = ev;
            enter_table(ev);
            result = arm_locked(r, *ev);
            if (!result) {
                failed = leave_table(r);
            }
        }
        free_table(failed);
        return result;
    }

    namespace {
        auto arm_locked(record &r, hw_events &ev) -> std::expected<void, error> {
            attrs a {.inheriting = attr_of(r), .own = attr_of(r)};
            a.own.inherit        = 0;
            a.own.inherit_thread = 0;

            const auto first = freeze::enumerate(
                SIGTRAP,
                [&](pid_t tid, freeze::blocked_fn /*blocked*/) -> std::expected<void, error> {
                    if (entry_of(ev, tid) == nullptr && add_entry(ev, tid, k_unarmed) == nullptr) {
                        return make_error(errc::not_enough_space, r.trap_address);
                    }
                    return {};
                });
            if (!first) {
                return std::unexpected {first.error()};
            }
            for (std::size_t pass = 0; pass < k_max_passes; ++pass) {
                bool       changed  = false;
                const auto complete = freeze::enumerate(
                    SIGTRAP,
                    [&](pid_t tid, freeze::blocked_fn /*blocked*/) -> std::expected<void, error> {
                        return arm_thread(r, ev, a, tid, changed);
                    });
                if (!complete) {
                    return std::unexpected {complete.error()};
                }
                if (!changed && *complete) {
                    break;
                }
            }
            return {};
        }
    } // namespace

    auto hw_disarm(record &r, const options & /*o*/) -> std::expected<void, error> {
        hw_events *ev = nullptr;
        {
            const tables_lock lock;
            ev = leave_table(r);
        }
        free_table(ev);
        return {};
    }

    auto hw_refresh(record & /*r*/, const options & /*o*/) -> std::expected<void, error> {
        return {};
    }

    auto perf_hit_of(const siginfo_t &info) -> std::optional<perf_hit> {
        if (info.si_signo != SIGTRAP || info.si_code != k_trap_perf) {
            return std::nullopt;
        }
        // The kernel's perf fields follow si_addr in the fault union: an unsigned long data,
        // then a 32-bit type and 32-bit flags. Neither musl nor glibc names them.
        const auto    *base  = reinterpret_cast<const unsigned char *>(&info);
        const auto     at    = static_cast<std::size_t>(
                                   reinterpret_cast<const unsigned char *>(&info.si_addr) - base) +
                               sizeof(void *);
        std::uintptr_t data  = 0;
        std::uint32_t  type  = 0;
        std::uint32_t  flags = 0;
        // Offsets within siginfo_t, whose union is far larger.
        // NOLINTBEGIN(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        std::memcpy(&data, base + at, sizeof(data));
        std::memcpy(&type, base + at + sizeof(data), sizeof(type));
        std::memcpy(&flags, base + at + sizeof(data) + sizeof(type), sizeof(flags));
        // NOLINTEND(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        const auto address = reinterpret_cast<std::uintptr_t>(info.si_addr);
        if (type != PERF_TYPE_BREAKPOINT || data != sig_data_of(address)) {
            return std::nullopt;
        }
        return perf_hit {.address = address, .late = (flags & k_trap_perf_async) != 0};
    }
} // namespace shng::detail::bp
#endif
