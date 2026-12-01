#include <cerrno>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <expected>
#include <fcntl.h>
#include <linux/futex.h>
#include <optional>
#include <span>
#include <string_view>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/ucontext.h>
#include <unistd.h>
#include <utility>

#include <safetyhook-ng/detail/function_ref.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/policy/threads.hpp>

#include "policy/posix/signal_freeze.hpp"

namespace shng::detail::freeze {
    namespace {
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
                if (auto r = fn(tid, [&]() -> bool { return blocked(tid, sig); }); !r) {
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

    /// Reads the SigBlk mask in /proc/self/task/<tid>/status.
    auto blocked(pid_t tid, int sig) -> bool {
        const int fd = open_task_file(tid, "/status");
        if (fd < 0) {
            return false;
        }
        // The mask is in hex, the bit for signal n at n - 1.
        const auto mask = status_field(fd, "\nSigBlk:\t", 16);
        return mask && ((*mask >> (sig - 1)) & 1U) != 0;
    }

    /// blocked() reads each thread's own status file, so a pass shares nothing.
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

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.gregs[REG_RIP] = static_cast<greg_t>(ip);
    }
#elifdef SHNG_ARCH_X86
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.gregs[REG_EIP]);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.gregs[REG_EIP] = static_cast<greg_t>(ip);
    }
#elifdef SHNG_ARCH_ARM64
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.pc);
    }

    void set_ip(ucontext_t &uc, std::uintptr_t ip) {
        uc.uc_mcontext.pc = ip;
    }
#elifdef SHNG_ARCH_RV64
    auto ip(const ucontext_t &uc) -> std::uintptr_t {
        return static_cast<std::uintptr_t>(uc.uc_mcontext.__gregs[REG_PC]);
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
