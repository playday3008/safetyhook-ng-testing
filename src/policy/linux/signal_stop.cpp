#include <cerrno>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>

#include <array>
#include <atomic>
#include <expected>
#include <fcntl.h>
#include <linux/futex.h>
#include <optional>
#include <sched.h>
#include <span>
#include <string_view>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/ucontext.h>
#include <type_traits>
#include <unistd.h>
#include <utility>

#include <safetyhook-ng/detail/freeze_lock.hpp>
#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace shng::detail {
    namespace {
        /// Most threads one freeze tracks. A slot index must fit the low 16 bits of the signal
        /// value.
        constexpr std::size_t k_max_threads = 4096;
        static_assert(k_max_threads <= 0xFFFF);

        /// `gone` means reaped, so its tid may be reused; `zombie` still holds its tid (a
        /// thread-group leader that exited while other threads run) but runs no user code;
        /// `blocked` had the signal blocked from before it was sent it until the settle grace
        /// ended, so it is no longer waited for.
        enum class slot_state : std::uint8_t { pending, arrived, gone, zombie, blocked };

        /// How long a freeze keeps waiting once every slot it still waits for has the signal
        /// blocked. A thread being created starts with every signal blocked and restores its
        /// mask as soon as it is scheduled; the grace gives it time to do so.
        constexpr std::uint64_t k_block_grace_ms = 5;

        // Everything below is written only by the freeze lock owner, except where a handler is
        // named as a writer.

        /// Thread id of each slot.
        constinit std::array<pid_t, k_max_threads> g_tids {};
        /// slot_state of each slot; the handler of that slot's thread stores `arrived`.
        constinit std::array<std::atomic<slot_state>, k_max_threads> g_states {};
        /// Whether each slot's thread read blocked when found, before it was sent the signal, and
        /// at every poll since, which is taken to mean it has not received the signal yet. Only
        /// such a slot may become `blocked`; cleared once the thread is seen unblocked.
        constinit std::array<bool, k_max_threads> g_blocked_before {};
        /// Generation in the high 16 bits, number of handlers inside the freeze in the low 16.
        /// A handler joins only while the generation matches the one in its signal value, so a
        /// late signal from an earlier freeze, or one arriving after this freeze has closed,
        /// touches nothing.
        constinit std::atomic<std::uint32_t> g_state {0};
        /// Futex word: 0 while handlers must wait, 1 once they may leave.
        alignas(std::atomic_ref<std::uint32_t>::required_alignment) constinit std::uint32_t
            g_release {0};
        /// Whether handlers apply g_maps on leaving, set only after fn succeeded.
        constinit std::atomic<bool>      g_apply {false};
        constinit const threads::ip_map *g_maps      = nullptr;
        constinit std::size_t            g_map_count = 0;

        static_assert(std::atomic<std::uint32_t>::is_always_lock_free);
        static_assert(std::atomic<slot_state>::is_always_lock_free);
        static_assert(std::atomic<bool>::is_always_lock_free);

        void futex_wait(std::uint32_t *word, std::uint32_t value) {
            syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, value, nullptr, nullptr, 0);
        }

        void futex_wake_all(std::uint32_t *word) {
            syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
        }

        void remap(void *context) {
            auto *uc = static_cast<ucontext_t *>(context);
#ifdef SHNG_ARCH_X64
            greg_t &ip = uc->uc_mcontext.gregs[REG_RIP];
#elifdef SHNG_ARCH_X86
            greg_t &ip = uc->uc_mcontext.gregs[REG_EIP];
#elifdef SHNG_ARCH_ARM64
            auto &ip = uc->uc_mcontext.pc;
#else
#    error "safetyhook-ng: no instruction pointer in ucontext_t for this architecture"
#endif
            const auto at = static_cast<std::uintptr_t>(ip);
            for (const threads::ip_map &m : std::span {g_maps, g_map_count}) {
                if (m.from == at) {
                    ip = static_cast<std::remove_reference_t<decltype(ip)>>(m.to);
                    return;
                }
            }
        }

        /// Async-signal-safe: atomics and raw syscalls only.
        void on_signal(int /*sig*/, siginfo_t *info, void *context) {
            const int saved_errno = errno;
            if (info->si_code != SI_QUEUE || info->si_pid != getpid()) {
                return;
            }
            const auto value = static_cast<std::uint32_t>(info->si_value.sival_int);
            const auto gen   = value >> 16;
            const auto slot  = value & 0xFFFFU;

            std::uint32_t s = g_state.load(std::memory_order_relaxed);
            do {
                if ((s >> 16) != gen || slot >= k_max_threads) {
                    return;
                }
            } while (!g_state.compare_exchange_weak(s,
                                                    s + 1,
                                                    std::memory_order_acquire,
                                                    std::memory_order_relaxed));

            // Index bounded by the loop or capacity guard.
            // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            g_states[slot].store(slot_state::arrived, std::memory_order_release);
            const std::atomic_ref<std::uint32_t> release {g_release};
            while (release.load(std::memory_order_acquire) == 0) {
                futex_wait(&g_release, 0);
            }
            if (g_apply.load(std::memory_order_relaxed)) {
                remap(context);
            }
            errno = saved_errno;
            g_state.fetch_sub(1, std::memory_order_release);
        }

        /// Holds the freeze lock if it could be taken within options::lock_timeout_ms.
        class freeze_guard {
          public:
            explicit freeze_guard(std::uint32_t timeout_ms)
                : owned_(freeze_lock_try_acquire(timeout_ms)) {}
            ~freeze_guard() {
                if (owned_) {
                    freeze_lock_release();
                }
            }
            freeze_guard(const freeze_guard &)                     = delete;
            auto operator=(const freeze_guard &) -> freeze_guard & = delete;
            freeze_guard(freeze_guard &&)                          = delete;
            auto operator=(freeze_guard &&) -> freeze_guard &      = delete;

            [[nodiscard]] auto owned() const -> bool { return owned_; }

          private:
            bool owned_;
        };

        auto is_default(const struct sigaction &sa) -> bool {
            return (sa.sa_flags & SA_SIGINFO) == 0 && sa.sa_handler == SIG_DFL;
        }

        auto now_ms() -> std::uint64_t {
            timespec ts {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            return (static_cast<std::uint64_t>(ts.tv_sec) * 1000U) +
                   (static_cast<std::uint64_t>(ts.tv_nsec) / 1000000U);
        }

        struct freeze {
            int           sig {};
            std::uint32_t gen {};
            pid_t         pid {};
            pid_t         self {};
            uid_t         uid {};
            std::size_t   count {};
        };

        /// Queues the signal to `tid` with `value`; returns 0 or an errno value.
        auto send(const freeze &f, pid_t tid, std::uint32_t value) -> int {
            siginfo_t info;
            std::memset(&info, 0, sizeof(info));
            info.si_signo           = f.sig;
            info.si_code            = SI_QUEUE;
            info.si_pid             = f.pid;
            info.si_uid             = f.uid;
            info.si_value.sival_int = static_cast<int>(value);
            if (syscall(SYS_rt_tgsigqueueinfo, f.pid, tid, f.sig, &info) == 0) {
                return 0;
            }
            return errno;
        }

        /// False once `tid` has been reaped. A thread that is exiting still exists but never
        /// takes the signal, so a pending slot is rechecked with this until it goes.
        auto alive(const freeze &f, pid_t tid) -> bool {
            return syscall(SYS_tgkill, f.pid, tid, 0) == 0 || errno != ESRCH;
        }

        /// Opens /proc/self/task/<tid> followed by `name` read-only; returns the descriptor or
        /// -1.
        auto open_task_file(pid_t tid, std::string_view name) -> int {
            constexpr std::string_view prefix = "/proc/self/task/";
            std::array<char, 64>       path {};
            std::size_t                len = prefix.copy(path.data(), prefix.size());
            std::array<char, 16>       digits {};
            std::size_t                nd = 0;
            for (auto v = static_cast<std::uint32_t>(tid); nd == 0 || v != 0; v /= 10) {
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                digits[nd++] = static_cast<char>('0' + (v % 10));
            }
            while (nd > 0) {
                path[len++] = digits[--nd];
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            }
            name.copy(path.data() + len, name.size());
            return ::open(path.data(), O_RDONLY | O_CLOEXEC);
        }

        /// True if /proc/self/task/<tid>/stat gives state Z or X. Such a thread accepts signals
        /// but never takes them, as a leader does after its main thread exits.
        auto exited(pid_t tid) -> bool {
            const int fd = open_task_file(tid, "/stat");
            if (fd < 0) {
                return false;
            }
            // "tid (comm) S ...": comm may hold spaces and parentheses, so the state follows
            // the last ')'. comm is at most 16 bytes, so the state is well inside the buffer.
            std::array<char, 128> buf {};
            const auto            n = ::read(fd, buf.data(), buf.size());
            ::close(fd);
            for (auto i = n; i-- > 0;) {
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (buf[static_cast<std::size_t>(i)] == ')') {
                    const auto at = static_cast<std::size_t>(i) + 2;
                    return std::cmp_less(at, n) && (buf[at] == 'Z' || buf[at] == 'X');
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                }
            }
            return false;
        }

        /// The value of a lowercase hex digit, or -1.
        auto hex_value(char c) -> int {
            if (c >= '0' && c <= '9') {
                return c - '0';
            }
            if (c >= 'a' && c <= 'f') {
                return c - 'a' + 10;
            }
            return -1;
        }

        /// Reads the number after `key` from the status file open on `fd` in `base` (10 or 16),
        /// and closes `fd`. `key` starts with the newline before the field: "Name:" is always
        /// the first line, so no field sought starts the file.
        auto status_field(int fd, std::string_view key, unsigned base)
            -> std::optional<std::uint64_t> {
            std::size_t           matched = 0;
            std::uint64_t         value   = 0;
            std::array<char, 256> buf {};
            for (;;) {
                const auto n = ::read(fd, buf.data(), buf.size());
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                if (n <= 0) {
                    break;
                }
                for (std::size_t i = 0; std::cmp_less(i, n); ++i) {
                    // Index bounded by the loop or capacity guard.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    const char c = buf[i];
                    if (matched == key.size()) {
                        const int digit = hex_value(c);
                        if (digit < 0 || std::cmp_greater_equal(digit, base)) {
                            ::close(fd);
                            return value;
                        }
                        value = (value * base) + static_cast<std::uint64_t>(digit);
                        // matched < key.size() on this branch.
                        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    } else if (c == key[matched]) {
                        ++matched;
                    } else {
                        matched = c == '\n' ? 1 : 0;
                    }
                }
            }
            ::close(fd);
            if (matched == key.size()) {
                return value;
            }
            return std::nullopt;
        }

        /// True if the SigBlk mask in /proc/self/task/<tid>/status has `sig`. Such a thread
        /// cannot take the signal before it unblocks it. False if the file cannot be read.
        auto blocks(pid_t tid, int sig) -> bool {
            const int fd = open_task_file(tid, "/status");
            if (fd < 0) {
                return false;
            }
            // The mask is in hex, the bit for signal n at n - 1.
            const auto mask = status_field(fd, "\nSigBlk:\t", 16);
            return mask && ((*mask >> (sig - 1)) & 1U) != 0;
        }

        /// The number of threads in the process, from /proc/self/status, if it can be read.
        auto thread_count() -> std::optional<std::uint64_t> {
            const int fd = ::open("/proc/self/status", O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                return std::nullopt;
            }
            return status_field(fd, "\nThreads:\t", 10);
        }

        auto parse_tid(const char *name) -> pid_t {
            pid_t tid = 0;
            if (*name == '\0') {
                return 0;
            }
            for (; *name != '\0'; ++name) {
                if (*name < '0' || *name > '9') {
                    return 0;
                }
                tid = (tid * 10) + (*name - '0');
            }
            return tid;
        }

        /// A tid whose slot is gone may have been reused by a new thread, so it counts as unknown.
        auto known(const freeze &f, pid_t tid) -> bool {
            for (std::size_t i = 0; i < f.count; ++i) {
                // Index bounded by the loop or capacity guard.
                // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                if (g_tids[i] == tid &&
                    g_states[i].load(std::memory_order_relaxed) != slot_state::gone) {
                    // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    return true;
                }
            }
            return false;
        }

        /// Sends the signal to the thread of `slot`, which is pending from here on unless the
        /// thread is gone. Returns 0 or an errno value other than ESRCH.
        auto signal_slot(const freeze &f, std::size_t slot) -> int {
            // Index bounded by the caller.
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            g_states[slot].store(slot_state::pending, std::memory_order_release);
            const int e = send(f, g_tids[slot], (f.gen << 16) | static_cast<std::uint32_t>(slot));
            if (e == ESRCH) {
                g_states[slot].store(slot_state::gone, std::memory_order_relaxed);
                // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                return 0;
            }
            return e;
        }

        struct scan_result {
            /// Threads given a slot and the signal.
            std::size_t added {};
            /// False if the thread count changed during the scan or differs from the number of
            /// threads it listed. A thread that exits while the listing stands on it ends the
            /// listing early, so such a scan can miss live threads.
            bool complete {};
        };

        /// Gives every thread in /proc/self/task that has no live slot a slot and the signal.
        auto signal_new_threads(freeze &f) -> std::expected<scan_result, error> {
            const auto before = thread_count();
            const int  fd     = ::open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (fd < 0) {
                return make_error(errc::thread_freeze_failed, 0, static_cast<std::uint32_t>(errno));
            }

            // linux_dirent64: u64 d_ino, s64 d_off, u16 d_reclen, u8 d_type, char d_name[].
            constexpr std::size_t k_reclen_offset = 16;
            constexpr std::size_t k_name_offset   = 19;

            alignas(8) std::array<char, 4096> buf {};
            std::size_t                       added  = 0;
            std::uint64_t                     listed = 0;
            for (;;) {
                const auto n = syscall(SYS_getdents64, fd, buf.data(), buf.size());
                if (n < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    const auto code = static_cast<std::uint32_t>(errno);
                    ::close(fd);
                    return make_error(errc::thread_freeze_failed, 0, code);
                }
                if (n == 0) {
                    break;
                }
                for (std::size_t at = 0; std::cmp_less(at, n);) {
                    std::uint16_t reclen = 0;
                    std::memcpy(&reclen, buf.data() + at + k_reclen_offset, sizeof(reclen));
                    const pid_t tid = parse_tid(buf.data() + at + k_name_offset);
                    at += reclen;
                    listed += static_cast<std::uint64_t>(tid > 0);
                    if (tid <= 0 || tid == f.self || known(f, tid)) {
                        continue;
                    }
                    if (f.count == k_max_threads) {
                        ::close(fd);
                        return make_error(errc::thread_freeze_failed);
                    }
                    const std::size_t slot = f.count++;
                    ++added;
                    // Index bounded by the loop or capacity guard.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    g_tids[slot] = tid;
                    // Sampled before the signal is sent: a thread blocking it then cannot be
                    // taking it, natively or under qemu-user, where a thread that is taking it
                    // can show every signal blocked.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    g_blocked_before[slot] = blocks(tid, f.sig);
                    if (const int e = signal_slot(f, slot); e != 0) {
                        ::close(fd);
                        return make_error(errc::thread_freeze_failed,
                                          0,
                                          static_cast<std::uint32_t>(e));
                    }
                }
            }
            ::close(fd);
            const auto after = thread_count();
            // Without the counts there is nothing to check against; such a scan is taken as
            // complete, as it was before the check existed.
            const bool complete = !before || !after || (*before == *after && *after == listed);
            return scan_result {.added = added, .complete = complete};
        }

        /// Waits until no slot is pending; false if `deadline` passes first. Once every pending
        /// slot read blocked when found and at every poll (g_blocked_before), it waits
        /// k_block_grace_ms more (no longer than `deadline`), then moves those slots to
        /// `blocked` and returns true. Their signal stays queued, so each parks once it
        /// unblocks the signal while the freeze is open; the final SIG_IGN discards it
        /// otherwise. A slot that blocks the signal only after it was sent it stays pending: a
        /// thread under qemu-user that is taking the signal shows it blocked, and the signal
        /// could reach it after the default action is back.
        // One poll loop over the slots with the grace state; splitting it would spread them.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto wait_arrivals(const freeze &f, std::uint64_t deadline) -> bool {
            bool          settling = false;
            std::uint64_t settle_end {};
            for (;;) {
                bool waiting = false;
                bool blocked = false;
                for (std::size_t i = 0; i < f.count; ++i) {
                    // Index bounded by the loop or capacity guard.
                    // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    slot_state st = g_states[i].load(std::memory_order_acquire);
                    if (st == slot_state::pending) {
                        slot_state to = slot_state::pending;
                        if (!alive(f, g_tids[i])) {
                            to = slot_state::gone;
                        } else if (exited(g_tids[i])) {
                            to = slot_state::zombie;
                        }
                        if (to != slot_state::pending) {
                            g_states[i].compare_exchange_strong(st, to, std::memory_order_relaxed);
                            st = g_states[i].load(std::memory_order_acquire);
                        }
                    }
                    if (st == slot_state::pending) {
                        if (g_blocked_before[i] && blocks(g_tids[i], f.sig)) {
                            blocked = true;
                        } else {
                            g_blocked_before[i] = false;
                            waiting             = true;
                        }
                        // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    }
                }
                if (!waiting && !blocked) {
                    return true;
                }
                const std::uint64_t now = now_ms();
                if (waiting) {
                    settling = false;
                } else if (!settling) {
                    settling   = true;
                    settle_end = now + k_block_grace_ms;
                } else if (now >= settle_end || now >= deadline) {
                    // No slot is waiting, so every pending one has g_blocked_before set.
                    for (std::size_t i = 0; i < f.count; ++i) {
                        slot_state st = slot_state::pending;
                        // Index bounded by the loop.
                        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                        g_states[i].compare_exchange_strong(st,
                                                            slot_state::blocked,
                                                            std::memory_order_relaxed);
                    }
                    return true;
                }
                if (waiting && now >= deadline) {
                    return false;
                }
                sched_yield();
            }
        }

        /// Signals other than the ones a fault or a debugger raises synchronously, which must
        /// stay deliverable.
        auto async_signals() -> sigset_t {
            sigset_t set;
            sigfillset(&set);
            for (const int sig : {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP}) {
                sigdelset(&set, sig);
            }
            return set;
        }
    } // namespace

    // The bounded lock take, signal claim, freeze passes, write and thaw share one freeze state,
    // so the steps stay in one body.
    // NOLINTNEXTLINE(readability-function-cognitive-complexity)
    auto signal_stop_run(int                                                offset,
                         std::span<const threads::ip_map>                   maps,
                         detail::function_ref<std::expected<void, error>()> fn,
                         const options &o) -> std::expected<void, error> {
        const freeze_guard guard {o.lock_timeout_ms};
        if (!guard.owned()) {
            return make_error(errc::thread_freeze_failed);
        }

        // While frozen, the installer takes no signal: a host handler could run the target, and
        // another freezer's signal would park the installer itself.
        const sigset_t block = async_signals();
        sigset_t       old_mask;
        pthread_sigmask(SIG_BLOCK, &block, &old_mask);

        struct sigaction ours {};
        ours.sa_sigaction = &on_signal;
        ours.sa_flags     = SA_SIGINFO | SA_RESTART;
        // A parked thread runs no host handler, which could execute the code being patched.
        sigfillset(&ours.sa_mask);

        struct sigaction old {};
        int              sig = 0;
        if (offset >= 0 && offset <= SIGRTMAX - SIGRTMIN) {
            for (int s = SIGRTMIN + offset; s <= SIGRTMAX; ++s) {
                struct sigaction cur {};
                if (sigaction(s, nullptr, &cur) != 0 || !is_default(cur)) {
                    continue;
                }
                if (sigaction(s, &ours, &old) != 0) {
                    continue;
                }
                if (is_default(old)) {
                    sig = s;
                    break;
                }
                // Taken between the two calls.
                sigaction(s, &old, nullptr);
            }
        }
        if (sig == 0) {
            pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
            return make_error(errc::thread_freeze_failed);
        }

        freeze f {.sig   = sig,
                  .gen   = ((g_state.load(std::memory_order_relaxed) >> 16) + 1) & 0xFFFFU,
                  .pid   = getpid(),
                  .self  = static_cast<pid_t>(syscall(SYS_gettid)),
                  .uid   = getuid(),
                  .count = 0};
        g_maps      = maps.data();
        g_map_count = maps.size();
        g_apply.store(false, std::memory_order_relaxed);
        std::atomic_ref<std::uint32_t> {g_release}.store(0, std::memory_order_relaxed);
        // No handler is inside: the previous freeze waited for all of them.
        g_state.store(f.gen << 16, std::memory_order_seq_cst);

        // Parked threads cannot start new ones, so a complete pass that finds none ends the
        // freeze. A thread left blocked after the grace can, and its new thread starts with
        // nothing pending; that is part of the risk the policy documents for it.
        const std::uint64_t        deadline = now_ms() + o.freeze_timeout_ms;
        std::expected<void, error> result {};
        bool                       frozen = false;
        for (;;) {
            const auto scan = signal_new_threads(f);
            if (!scan) {
                result = std::unexpected {scan.error()};
                break;
            }
            if (!wait_arrivals(f, deadline)) {
                result = make_error(errc::thread_freeze_failed);
                break;
            }
            if (scan->added == 0 && scan->complete) {
                frozen = true;
                break;
            }
            if (now_ms() >= deadline) {
                result = make_error(errc::thread_freeze_failed);
                break;
            }
        }

        if (frozen) {
            result = fn();
            g_apply.store(result.has_value(), std::memory_order_relaxed);
        }

        std::atomic_ref<std::uint32_t> {g_release}.store(1, std::memory_order_release);
        futex_wake_all(&g_release);

        // Close the generation, then wait for every handler that joined it to leave.
        std::uint32_t s = g_state.load(std::memory_order_relaxed);
        while (!g_state.compare_exchange_weak(s,
                                              ((((s >> 16) + 1) & 0xFFFFU) << 16) | (s & 0xFFFFU),
                                              std::memory_order_acq_rel,
                                              std::memory_order_relaxed)) {
        }
        while ((g_state.load(std::memory_order_acquire) & 0xFFFFU) != 0) {
            sched_yield();
        }

        // SIG_IGN discards every instance still pending, such as one sent to a thread that
        // blocks the signal, which would otherwise hit the restored default action later.
        struct sigaction ignore {};
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        sigaction(sig, &ignore, nullptr);
        sigaction(sig, &old, nullptr);

        g_maps      = nullptr;
        g_map_count = 0;
        pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
        return result;
    }
} // namespace shng::detail
