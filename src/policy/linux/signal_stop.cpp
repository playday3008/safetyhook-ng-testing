#include <cerrno>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>

#include <array>
#include <charconv>
#include <expected>
#include <fcntl.h>
#include <linux/futex.h>
#include <optional>
#include <span>
#include <string_view>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/ucontext.h>
#include <system_error>
#include <unistd.h>
#include <utility>

#include <shng/detail/function_ref.hpp>
#include <shng/error.hpp>
#include <shng/options.hpp>
#include <shng/policy/threads.hpp>

#include "policy/posix/signal_freeze.hpp"

namespace shng::detail::freeze {
    namespace {
        /// PF_IO_WORKER and PF_USER_WORKER in a task's stat flags: a kernel worker of the
        /// process, such as an io_uring or vhost worker, which runs no user code.
        constexpr std::uint32_t k_pf_io_worker   = 0x10;
        constexpr std::uint32_t k_pf_user_worker = 0x4000;

        /// The SigBlk bits that only libc's own block of every signal sets. glibc's sigaddset and
        /// sigfillset leave these signals out and its mask calls strip them from any set. musl's
        /// sigaddset and sigfillset leave them out, but its pthread_sigmask passes a set filled by
        /// hand to the kernel as it is, and a thread with such a mask reads as inside the block.
#ifdef __GLIBC__
        // Signal 33, SIGSETXID. SIGCANCEL (32) is left out: the SIGEV_THREAD helper keeps it
        // blocked for good.
        constexpr std::uint64_t k_internal_mask = std::uint64_t {1} << 32U;
#else
        // musl: signals 33 and 34, SIGCANCEL and SIGSYNCCALL. SIGTIMER (32) is left out: the
        // timer helper keeps it blocked for good.
        constexpr std::uint64_t k_internal_mask = (std::uint64_t {1} << 32U) |
                                                  (std::uint64_t {1} << 33U);
#endif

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

        /// The fields of /proc/self/task/<tid>/stat the freeze reads.
        struct stat_fields {
            char          state {};
            std::uint32_t flags {};
        };

        /// Reads /proc/self/task/<tid>/stat; nothing if it cannot be read.
        auto task_stat(pid_t tid) -> std::optional<stat_fields> {
            const int fd = open_task_file(tid, "/stat");
            if (fd < 0) {
                return std::nullopt;
            }
            // "tid (comm) S ppid pgrp session tty_nr tpgid flags ...": comm may hold spaces and
            // parentheses, so the state follows the last ')'. comm is at most 16 bytes and each
            // number at most 11, so flags ends well inside the buffer.
            std::array<char, 128> buf {};
            const auto            n = ::read(fd, buf.data(), buf.size());
            ::close(fd);
            if (n <= 0) {
                return std::nullopt;
            }
            const std::string_view text {buf.data(), static_cast<std::size_t>(n)};
            const auto             close = text.rfind(')');
            if (close == std::string_view::npos || close + 2 >= text.size()) {
                return std::nullopt;
            }
            std::string_view rest = text.substr(close + 2);
            stat_fields      out {.state = rest.front()};
            // flags is the sixth field after the state.
            for (int field = 0; field < 6; ++field) {
                const auto space = rest.find(' ');
                if (space == std::string_view::npos) {
                    return std::nullopt;
                }
                rest.remove_prefix(space + 1);
            }
            const auto end = rest.find(' ');
            if (end == std::string_view::npos) {
                return std::nullopt;
            }
            const char *const first  = rest.data();
            const char *const last   = first + end;
            const auto        parsed = std::from_chars(first, last, out.flags);
            if (parsed.ec != std::errc {} || parsed.ptr != last) {
                return std::nullopt;
            }
            return out;
        }

        /// True if /proc/self/task/<tid>/stat gives state Z or X. Such a thread accepts signals
        /// but never takes them, as a leader does after its main thread exits.
        auto exited(pid_t tid) -> bool {
            const auto stat = task_stat(tid);
            return stat && (stat->state == 'Z' || stat->state == 'X');
        }

        /// The CPU time thread `tid` of this process has consumed, from its CPU-time clock, or
        /// nothing once the thread is gone.
        auto thread_cpu_ns(pid_t tid) -> std::optional<std::uint64_t> {
            // The kernel's id for a thread's CPU-time clock: CPUCLOCK_SCHED (2) with the
            // per-thread bit (4), on the bitwise complement of the tid.
            const auto id = static_cast<clockid_t>((~static_cast<unsigned>(tid) << 3U) | 6U);
            timespec   ts {};
            if (clock_gettime(id, &ts) != 0) {
                return std::nullopt;
            }
            return (static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000U) +
                   static_cast<std::uint64_t>(ts.tv_nsec);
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
    } // namespace

    /// Reads /proc/self/task. A thread that exits while the listing stands on it ends the
    /// listing early, so the listing is complete only if /proc/self/status counts as many
    /// threads before and after it as it listed.
    auto enumerate(int sig, thread_fn fn) -> std::expected<bool, error> {
        const auto before = thread_count();
        const int  fd     = ::open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) {
            return make_error(errc::thread_freeze_failed, 0, static_cast<std::uint32_t>(errno));
        }

        // linux_dirent64: u64 d_ino, s64 d_off, u16 d_reclen, u8 d_type, char d_name[].
        constexpr std::size_t k_reclen_offset = 16;
        constexpr std::size_t k_name_offset   = 19;

        alignas(8) std::array<char, 4096> buf {};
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
                if (tid <= 0) {
                    continue;
                }
                if (auto r = fn(tid, [&] -> thread_sample { return sample(tid, sig); }); !r) {
                    ::close(fd);
                    return std::unexpected {r.error()};
                }
            }
        }
        ::close(fd);
        const auto after = thread_count();
        // Without the counts there is nothing to check against; such a listing is taken as
        // complete, as it was before the check existed.
        return !before || !after || (*before == *after && *after == listed);
    }

    auto self() -> pid_t {
        return static_cast<pid_t>(syscall(SYS_gettid));
    }

    auto send(pid_t tid, const siginfo_t &info) -> int {
        if (syscall(SYS_rt_tgsigqueueinfo, info.si_pid, tid, info.si_signo, &info) == 0) {
            return 0;
        }
        return errno;
    }

    /// Reads the thread's CPU-time clock, then its stat file, then the SigBlk mask in its status
    /// file.
    auto sample(pid_t tid, int sig) -> thread_sample {
        const auto cpu_ns = thread_cpu_ns(tid);
        if (!cpu_ns) {
            return {};
        }
        const auto stat = task_stat(tid);
        if (!stat) {
            return {};
        }
        const int fd = open_task_file(tid, "/status");
        if (fd < 0) {
            return {};
        }
        // The mask is in hex, the bit for signal n at n - 1.
        const auto mask = status_field(fd, "\nSigBlk:\t", 16);
        if (!mask) {
            return {};
        }
        return {
            .blocked  = ((*mask >> (sig - 1)) & 1U) != 0,
            .internal = (*mask & k_internal_mask) != 0,
            .worker   = (stat->flags & (k_pf_io_worker | k_pf_user_worker)) != 0,
            .asleep   = stat->state == 'S' || stat->state == 'T' || stat->state == 't',
            .cpu_ns   = *cpu_ns,
            .valid    = true,
        };
    }

    /// sample() reads each thread's own status file, so a pass shares nothing.
    void begin_pass() {}

    /// A thread that is exiting still exists but never takes the signal, so a pending slot is
    /// rechecked with this until it goes.
    auto liveness_of(pid_t pid, pid_t tid) -> liveness {
        if (syscall(SYS_tgkill, pid, tid, 0) != 0 && errno == ESRCH) {
            return liveness::gone;
        }
        return exited(tid) ? liveness::exited : liveness::running;
    }

    void wait(std::uint32_t *word, std::uint32_t value) {
        syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, value, nullptr, nullptr, 0);
    }

    void wake_all(std::uint32_t *word) {
        syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
    }

#ifdef SHNG_ARCH_X64
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.gregs[REG_RIP]);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.gregs[REG_RSP]);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(ip);
    }
#elifdef SHNG_ARCH_X86
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.gregs[REG_EIP]);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.gregs[REG_ESP]);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.gregs[REG_EIP] = static_cast<greg_t>(ip);
    }
#elifdef SHNG_ARCH_ARM64
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.pc);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.sp);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.pc = ip;
    }
#elifdef SHNG_ARCH_RV64
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.__gregs[REG_PC]);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.__gregs[REG_SP]);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.__gregs[REG_PC] = static_cast<greg_t>(ip);
    }
#elifdef SHNG_ARCH_ARM32
    // The Thumb state travels in the T bit of cpsr, not in bit 0 of pc, so pc is the plain
    // address in both states.
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.arm_pc);
    }

    auto sp(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.arm_sp);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.arm_pc = static_cast<decltype(uc.uc_mcontext.arm_pc)>(ip);
    }
#else
#    error "safetyhook-ng: no instruction pointer in ucontext_t for this architecture"
#endif

    void unwind_return(ucontext_t & /*uc*/) {}

    void prepare_return(ucontext_t & /*uc*/) {}
} // namespace shng::detail::freeze

namespace shng::detail {
    auto signal_stop_run(int                                                offset,
                         std::span<const threads::ip_map>                   maps,
                         detail::function_ref<std::expected<void, error>()> fn,
                         const options &o) -> std::expected<void, error> {
        return freeze::run(offset, maps, fn, o);
    }
} // namespace shng::detail
