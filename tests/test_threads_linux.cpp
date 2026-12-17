#include <cerrno>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include <algorithm>
#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <dirent.h>
#include <expected>
#include <fcntl.h>
#include <ios>
#include <limits>
#include <linux/io_uring.h>
#include <optional>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <span>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <thread>
#include <type_traits>
#include <ucontext.h>
#include <unistd.h>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>
#include <shng/detail/freeze_lock.hpp>
#include <shng/error.hpp>
#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/memory.hpp>
#include <shng/policy/patch.hpp>
#include <shng/policy/threads.hpp>

#include "support/code_buffer.hpp"
#include "support/describe.hpp"
#include "support/signal_stop_support.hpp"
#include "support/time_scale.hpp"

#ifdef SHNG_TEST_INTERNALS
#    include "policy/posix/signal_freeze.hpp"
#endif

namespace {
    using namespace shng;
    using namespace std::chrono_literals;
    using namespace shng::test;

    using stop_policies = with_threads<default_policies, threads::linux_signal_stop<>>;

    using ret43_hook = inline_hook<int(), stop_policies>;
    using retry_hook = inline_hook<int(), test::retry_policies<stop_policies>>;

    /// The state letter /proc reports for thread `tid` of this process, or 0.
    auto task_state(pid_t tid) -> char {
        std::array<char, 64> path {};
        std::snprintf(path.data(), path.size(), "/proc/self/task/%d/stat", static_cast<int>(tid));
        const int fd = ::open(path.data(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return 0;
        }
        std::array<char, 512> buf {};
        const auto            n = ::read(fd, buf.data(), buf.size() - 1);
        ::close(fd);
        const char *paren = n > 0 ? std::strrchr(buf.data(), ')') : nullptr;
        return paren != nullptr && paren[1] == ' ' ? paren[2] : 0;
    }

    /// The flags field of /proc/self/task/<tid>/stat, if it can be read.
    auto task_flags(pid_t tid) -> std::optional<std::uint32_t> {
        std::array<char, 64> path {};
        std::snprintf(path.data(), path.size(), "/proc/self/task/%d/stat", static_cast<int>(tid));
        const int fd = ::open(path.data(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return std::nullopt;
        }
        std::array<char, 512> buf {};
        const auto            n = ::read(fd, buf.data(), buf.size() - 1);
        ::close(fd);
        std::string_view text {buf.data(), n > 0 ? static_cast<std::size_t>(n) : 0};
        const auto       paren = text.rfind(')');
        if (paren == std::string_view::npos) {
            return std::nullopt;
        }
        text.remove_prefix(paren + 1);
        // State, ppid, pgrp, session, tty_nr and tpgid come before the flags.
        for (int field = 0; field < 6; ++field) {
            const auto at  = text.find_first_not_of(' ');
            const auto end = at == std::string_view::npos ? at : text.find(' ', at);
            if (end == std::string_view::npos) {
                return std::nullopt;
            }
            text.remove_prefix(end);
        }
        text.remove_prefix(std::min(text.find_first_not_of(' '), text.size()));
        std::uint32_t flags = 0;
        const auto    r     = std::from_chars(text.data(), text.data() + text.size(), flags);
        return r.ec == std::errc {} ? std::optional {flags} : std::nullopt;
    }

    /// True if kernel release `release`, such as "5.10.0-27-riscv64", is at least
    /// `major`.`minor`, or cannot be read as a version.
    auto release_at_least(std::string_view release, unsigned major, unsigned minor) -> bool {
        const char *const end = release.data() + release.size();
        unsigned          maj = 0;
        unsigned          min = 0;
        const auto        r   = std::from_chars(release.data(), end, maj);
        if (r.ec != std::errc {} || r.ptr == end || *r.ptr != '.' ||
            std::from_chars(r.ptr + 1, end, min).ec != std::errc {}) {
            return true;
        }
        return maj != major ? maj > major : min >= minor;
    }

    /// True if /proc/self/task lists a kernel worker of this process: a task with PF_IO_WORKER
    /// or PF_USER_WORKER in its flags.
    auto has_kernel_worker() -> bool {
        DIR *const dir = ::opendir("/proc/self/task");
        if (dir == nullptr) {
            return false;
        }
        bool found = false;
        while (const dirent *e = ::readdir(dir)) {
            pid_t      tid = 0;
            const auto len = std::strlen(e->d_name);
            if (std::from_chars(e->d_name, e->d_name + len, tid).ec != std::errc {}) {
                continue;
            }
            const auto flags = task_flags(tid);
            if (flags && (*flags & (0x10U | 0x4000U)) != 0) {
                found = true;
                break;
            }
        }
        ::closedir(dir);
        return found;
    }

    auto current_tid() -> pid_t {
        return static_cast<pid_t>(syscall(SYS_gettid));
    }

    /// Every real-time signal.
    auto rt_set() -> sigset_t {
        sigset_t set;
        sigemptyset(&set);
        for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
            sigaddset(&set, sig);
        }
        return set;
    }

    /// Closes `fd` when it goes out of scope.
    class fd_guard {
      public:
        explicit fd_guard(int fd) : fd_(fd) {}
        fd_guard(const fd_guard &)                     = delete;
        auto operator=(const fd_guard &) -> fd_guard & = delete;
        ~fd_guard() { ::close(fd_); }

      private:
        int fd_;
    };

    /// True if thread `tid` of this process has `sig` in the SigBlk mask of its status file.
    auto blocks_signal(pid_t tid, int sig) -> bool {
        std::array<char, 64> path {};
        std::snprintf(path.data(), path.size(), "/proc/self/task/%d/status", static_cast<int>(tid));
        const int fd = ::open(path.data(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            return false;
        }
        std::array<char, 4096> buf {};
        const auto             n = ::read(fd, buf.data(), buf.size() - 1);
        ::close(fd);
        const std::string_view     text {buf.data(), n > 0 ? static_cast<std::size_t>(n) : 0};
        constexpr std::string_view key = "\nSigBlk:";
        const auto                 at  = text.find(key);
        if (at == std::string_view::npos) {
            return false;
        }
        std::uint64_t mask = 0;
        for (const char c : text.substr(at + key.size())) {
            if (c >= '0' && c <= '9') {
                mask = (mask << 4U) | static_cast<std::uint64_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                mask = (mask << 4U) | static_cast<std::uint64_t>(c - 'a' + 10);
            } else if (c != '\t' && c != ' ') {
                break;
            }
        }
        return sig >= 1 && sig <= 64 && ((mask >> static_cast<unsigned>(sig - 1)) & 1U) != 0;
    }

    /// A thread that cannot take the stop signal although signal_stop does not see it block
    /// the signal. Natively it is the parent side of a vfork, which sleeps uninterruptibly until
    /// the child, waiting on a pipe, exits on release(). With `block_rt`, the thread blocks every
    /// real-time signal before the vfork.
    class stalled_thread {
      public:
        explicit stalled_thread(bool block_rt = false) : block_rt_(block_rt) {
            REQUIRE(::pipe2(pipe_.data(), O_CLOEXEC) == 0);
            thread_ = std::thread([this] { run(); });
            wait_for([&] { return tid_.load() != 0; });
            for (int i = 0; i < 5000 && task_state(tid_.load()) != 'D'; ++i) {
                std::this_thread::sleep_for(1ms);
            }
            REQUIRE(task_state(tid_.load()) == 'D');
        }
        stalled_thread(const stalled_thread &)                     = delete;
        auto operator=(const stalled_thread &) -> stalled_thread & = delete;
        ~stalled_thread() { release(); }

        /// Lets the thread go and joins it; true if its child exited normally.
        auto release() -> bool {
            if (thread_.joinable()) {
                const char go = 1;

                [[maybe_unused]] const ssize_t sent = ::write(pipe_[1], &go, 1);
                thread_.join();
                ::close(pipe_[0]);
                ::close(pipe_[1]);
            }
            return ok_.load();
        }

      private:
        void run() {
            if (block_rt_) {
                const sigset_t set = rt_set();
                pthread_sigmask(SIG_BLOCK, &set, nullptr);
            }
            tid_.store(static_cast<pid_t>(syscall(SYS_gettid)));
            // The child only blocks in read and exits, both raw system calls.
            // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.vfork)
            const pid_t child = vfork();
            if (child == 0) {
                char go = 0;
                syscall(SYS_read, pipe_[0], &go, 1);
                syscall(SYS_exit_group, 0);
            }
            int status = 0;
            ok_.store(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status));
        }

        bool               block_rt_;
        std::array<int, 2> pipe_ {-1, -1};
        std::atomic<pid_t> tid_ {0};
        std::atomic<bool>  ok_ {false};
        std::thread        thread_;
    };

    /// Unmaps a mapping when it goes out of scope.
    class mapping {
      public:
        mapping(void *at, std::size_t size) : at_(at), size_(size) {}
        mapping(const mapping &)                     = delete;
        auto operator=(const mapping &) -> mapping & = delete;
        mapping(mapping &&)                          = delete;
        auto operator=(mapping &&) -> mapping &      = delete;
        ~mapping() {
            if (at_ != MAP_FAILED) {
                ::munmap(at_, size_);
            }
        }

        [[nodiscard]] auto get() const -> void * { return at_; }

      private:
        void       *at_;
        std::size_t size_;
    };

    /// A thread that submits one IORING_OP_READ with IOSQE_ASYNC on an empty pipe, which the
    /// kernel hands to an io-wq worker of the process, and keeps the ring until stopped. The
    /// io-wq workers belong to the submitting thread and end with it.
    class uring_reader {
      public:
        uring_reader() : thread_([this] -> void { run(); }) {
            wait_for([&] -> bool { return result_.load() != k_running; });
        }
        uring_reader(const uring_reader &)                     = delete;
        auto operator=(const uring_reader &) -> uring_reader & = delete;
        uring_reader(uring_reader &&)                          = delete;
        auto operator=(uring_reader &&) -> uring_reader &      = delete;
        ~uring_reader() { stop(); }

        /// 0 once the read is submitted; otherwise the errno of the step that failed, negated
        /// for io_uring_setup.
        [[nodiscard]] auto result() const -> int { return result_.load(); }

        void stop() {
            if (thread_.joinable()) {
                stop_.store(true);
                stop_.notify_all();
                thread_.join();
            }
        }

      private:
        static constexpr int k_running = std::numeric_limits<int>::min();

        void run() {
            io_uring_params params {};
            const auto      ring = static_cast<int>(syscall(SYS_io_uring_setup, 1, &params));
            if (ring < 0) {
                result_.store(-errno);
                return;
            }
            const fd_guard     ring_guard {ring};
            std::array<int, 2> fds {-1, -1};
            if (::pipe2(fds.data(), O_CLOEXEC) != 0) {
                result_.store(errno);
                return;
            }
            const fd_guard    read_end {fds.at(0)};
            const fd_guard    write_end {fds.at(1)};
            const std::size_t sq_size   = params.sq_off.array + (params.sq_entries * sizeof(__u32));
            const std::size_t sqes_size = params.sq_entries * sizeof(io_uring_sqe);
            const mapping     sq {::mmap(nullptr,
                                         sq_size,
                                         PROT_READ | PROT_WRITE,
                                         MAP_SHARED | MAP_POPULATE,
                                         ring,
                                         IORING_OFF_SQ_RING),
                                  sq_size};
            const mapping     sqes {::mmap(nullptr,
                                           sqes_size,
                                           PROT_READ | PROT_WRITE,
                                           MAP_SHARED | MAP_POPULATE,
                                           ring,
                                           IORING_OFF_SQES),
                                    sqes_size};
            if (sq.get() == MAP_FAILED || sqes.get() == MAP_FAILED) {
                result_.store(errno);
                return;
            }
            // The io_uring ABI: union fields of the entry and offsets into the shared ring.
            // NOLINTBEGIN(cppcoreguidelines-pro-type-union-access,cppcoreguidelines-pro-type-reinterpret-cast,cppcoreguidelines-pro-bounds-pointer-arithmetic)
            auto *const sqe       = static_cast<io_uring_sqe *>(sqes.get());
            *sqe                  = io_uring_sqe {};
            sqe->opcode           = IORING_OP_READ;
            sqe->flags            = IOSQE_ASYNC;
            sqe->fd               = fds.at(0);
            sqe->addr             = reinterpret_cast<std::uintptr_t>(&byte_);
            sqe->len              = 1;
            sqe->off              = ~__u64 {0};
            auto *const ring_base = static_cast<char *>(sq.get());
            *reinterpret_cast<__u32 *>(ring_base + params.sq_off.array) = 0;
            const std::atomic_ref<__u32> tail {
                *reinterpret_cast<__u32 *>(ring_base + params.sq_off.tail)};
            // NOLINTEND(cppcoreguidelines-pro-type-union-access,cppcoreguidelines-pro-type-reinterpret-cast,cppcoreguidelines-pro-bounds-pointer-arithmetic)
            tail.store(tail.load() + 1, std::memory_order_release);
            if (syscall(SYS_io_uring_enter, ring, 1, 0, 0, nullptr, 0) != 1) {
                result_.store(errno);
                return;
            }
            result_.store(0);
            stop_.wait(false);
        }

        // Never written: the pipe stays empty, and the ring cancels the read as it closes.
        char              byte_ {};
        std::atomic<int>  result_ {k_running};
        std::atomic<bool> stop_ {false};
        std::thread       thread_;
    };
} // namespace

TEST_CASE("signal_stop is the linux default", "[threads]") {
    STATIC_REQUIRE(
        std::is_same_v<shng::default_policies::threads, shng::threads::linux_signal_stop<>>);
    STATIC_REQUIRE(
        std::is_same_v<shng::threads::platform_default, shng::threads::linux_signal_stop<>>);
    STATIC_REQUIRE(shng::threads::thread_policy<shng::threads::linux_signal_stop<3>>);
}

TEST_CASE("hooking a function other threads are spinning in", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *fn = code.as<int()>();

    std::atomic<int>           wrong {0};
    std::atomic<int>           hooked {0};
    std::atomic<std::uint64_t> calls {0};
    spin_workers               workers;
    workers.spawn(4, [&](const std::atomic<bool> &stop) {
        while (!stop.load(std::memory_order_relaxed)) {
            const int r = fn();
            if (r == 7) {
                hooked.fetch_add(1, std::memory_order_relaxed);
            } else if (r != 43) {
                wrong.fetch_add(1, std::memory_order_relaxed);
            }
            calls.fetch_add(1, std::memory_order_relaxed);
        }
    });
    wait_for([&] { return calls.load() >= 4000; });

    int failures = 0;
    for (int i = 0; i < 200; ++i) {
        auto h = ret43_hook::create(fn, &seven);
        if (!h) {
            ++failures;
            continue;
        }
        std::this_thread::sleep_for(100us);
        h->reset();
    }
    workers.stop();

    CHECK(failures == 0);
    CHECK(wrong.load() == 0);
    CHECK(hooked.load() > 0);
    CHECK(fn() == 43);
}

TEST_CASE("ip inside stolen bytes is moved to trampoline", "[threads]") {
    using hook_t = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
    auto code    = test::make_code(k_spin);
    REQUIRE(code.address() != 0);

    volatile std::uint8_t flag {0};
    std::atomic<bool>     entered {false};
    std::atomic<int>      result {0};
    std::thread           worker([&] {
        entered.store(true);
        result.store(call_spin(short_code_entry<spin_fn>(code.address()), &flag));
    });
    wait_for([&] { return entered.load(); });
    // Long enough that the worker sits in the loop when it is frozen.
    std::this_thread::sleep_for(50ms);

    options o;
    // The absolute form on ARM64 clobbers x16, which k_spin leaves dead. RV64 ignores it.
    o.allow_scratch_clobber = true;
    auto h = hook_t::create(short_code_entry<spin_fn>(code.address()), &spin_seven, o);
    flag   = 1;
    worker.join();

    REQUIRE(h.has_value());
    CHECK(h->original_bytes().size() == k_spin_stolen);
    // 42 only if the worker left the loop through the trampoline copy; 7 would mean it was not
    // yet inside the target, and a missed remap would have crashed in the patch bytes.
    CHECK(result.load() == 42);
}

struct flags_memory {
    static inline std::atomic<int> sa_flags {-1};
    static inline std::atomic<int> sig {0};

    static void prepare() { memory::posix_mprotect::prepare(); }
    static auto protect(std::uintptr_t address, std::size_t size, os::access prot)
        -> std::expected<memory::restore_token, error> {
        return memory::posix_mprotect::protect(address, size, prot);
    }
    static void restore(const memory::restore_token &token) {
        memory::posix_mprotect::restore(token);
    }
    static auto write(std::uintptr_t address, std::span<const std::uint8_t> bytes)
        -> std::expected<void, error> {
        struct sigaction cur {};
        if (sigaction(sig.load(), nullptr, &cur) == 0) {
            sa_flags.store(cur.sa_flags);
        }
        return memory::posix_mprotect::write(address, bytes);
    }
};

TEST_CASE("signal_stop takes the stop signal on the alternate stack", "[threads]") {
    using flags_hook = inline_hook<int(), with_memory<stop_policies, flags_memory>>;
    auto code        = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    const int sig = stop_signal();
    REQUIRE(sig != 0);
    flags_memory::sig.store(sig);
    flags_memory::sa_flags.store(-1);
    auto h = flags_hook::create(code.as<int()>(), &seven);
    REQUIRE(h.has_value());

    const int flags = flags_memory::sa_flags.load();
    REQUIRE(flags != -1);
    CHECK((flags & SA_ONSTACK) != 0);
    CHECK((flags & SA_SIGINFO) != 0);
}

TEST_CASE("signal_stop fails a freeze that would move a thread inside a handler on its alternate "
          "stack",
          "[threads]") {
    using hook_t = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
    auto code    = test::make_code(k_spin);
    REQUIRE(code.address() != 0);
    auto      *target = short_code_entry<spin_fn>(code.address());
    const auto before = bytes_at(code.address(), k_spin.size());

    handler_thread nested {handler_entry::altstack};
    REQUIRE(nested.inside());

    options o;
    // The absolute form on ARM64 clobbers x16, which k_spin leaves dead. RV64 ignores it.
    o.allow_scratch_clobber = true;
    o.freeze_timeout_ms     = 300 * time_scale();
    const auto refused      = hook_t::create(target, &spin_seven, o);
    INFO(test::describe(refused));
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().code == errc::thread_freeze_failed);
    CHECK(bytes_at(code.address(), k_spin.size()) == before);

    nested.release();
    const auto h = hook_t::create(target, &spin_seven, o);
    INFO(test::describe(h));
    CHECK(h.has_value());
}

TEST_CASE("signal_stop with no maps ignores a thread on its alternate stack", "[threads]") {
    const handler_thread nested {handler_entry::altstack};
    REQUIRE(nested.inside());

    options o;
    o.freeze_timeout_ms = 300 * time_scale();
    bool       ran      = false;
    const auto frozen   = threads::linux_signal_stop<>::run_frozen<memory::posix_mprotect>(
        {},
        [&ran]() -> std::expected<void, error> {
            ran = true;
            return {};
        },
        o);
    INFO(test::describe(frozen));
    CHECK(frozen.has_value());
    CHECK(ran);
}

TEST_CASE("signal_stop fails a freeze that would move a thread inside a fault handler",
          "[threads]") {
    using hook_t = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
    auto code    = test::make_code(k_spin);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_spin.size());

    const handler_thread nested {handler_entry::fault};
    REQUIRE(nested.inside());

    options o;
    o.allow_scratch_clobber = true;
    o.freeze_timeout_ms     = 300 * time_scale();
    const auto refused = hook_t::create(short_code_entry<spin_fn>(code.address()), &spin_seven, o);
    INFO(test::describe(refused));
    REQUIRE_FALSE(refused.has_value());
    CHECK(refused.error().code == errc::thread_freeze_failed);
    CHECK(bytes_at(code.address(), k_spin.size()) == before);
}

TEST_CASE("signal_stop stops threads that are being created", "[threads]") {
    using marking_hook = inline_hook<int(), with_memory<stop_policies, marking_memory>>;
    auto code          = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    const auto r =
        hook_while_creating<marking_hook>(reinterpret_cast<void *>(code.address()), 200, o);

    INFO("first error " << test::describe(r.first_error));
    CAPTURE(r.ran_during_write,
            r.wrong,
            r.create_errors,
            r.disable_errors,
            r.create_timeouts,
            r.disable_timeouts,
            r.created);
    CHECK(r.ran_during_write == 0);
    CHECK(r.wrong == 0);
    CHECK(r.create_errors == 0);
    CHECK(r.disable_errors == 0);
    CHECK(r.create_timeouts == 0);
    CHECK(r.disable_timeouts == 0);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop waits for a thread inside posix_spawn", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    fifo_spawn spawner([]() -> pid_t { return static_cast<pid_t>(syscall(SYS_gettid)); }, 50);
    REQUIRE(spawner.ready());
    // The spawning thread waits for its child, which blocks opening the FIFO before it execs.
    for (int i = 0; i < 5000 && task_state(spawner.tid()) != 'D'; ++i) {
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE(task_state(spawner.tid()) == 'D');

    options o;
    o.freeze_timeout_ms = 2000 * time_scale();
    const auto start    = std::chrono::steady_clock::now();
    spawner.release();
    auto       h       = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    const bool hooked  = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }

    INFO("first error " << test::describe(h));
    CHECK(hooked);
    // The freeze waited for the spawn to end instead of going on without the thread.
    CHECK(elapsed >= 50ms);
    CHECK(spawner.finish());
}

TEST_CASE("signal_stop stops threads being created on one starved CPU", "[threads]") {
    using marking_hook = inline_hook<int(), with_memory<stop_policies, marking_memory>>;
    auto code          = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    // Threads inherit the affinity of their creator, so everything below runs on one CPU.
    struct affinity_guard {
        cpu_set_t saved {};
        bool      set {false};
        affinity_guard() { set = sched_getaffinity(0, sizeof saved, &saved) == 0; }
        ~affinity_guard() {
            if (set) {
                sched_setaffinity(0, sizeof saved, &saved);
            }
        }
    } guard;
    REQUIRE(guard.set);
    const int cpu = sched_getcpu();
    REQUIRE(cpu >= 0);
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(cpu, &one);
    REQUIRE(sched_setaffinity(0, sizeof one, &one) == 0);

    // Spinners that block the freeze's signal never take it, and keep the CPU busy.
    spin_workers spinners;
    spinners.spawn(3, [](const std::atomic<bool> &stop) {
        const sigset_t set = rt_set();
        pthread_sigmask(SIG_BLOCK, &set, nullptr);
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    const auto r =
        hook_while_creating<marking_hook>(reinterpret_cast<void *>(code.address()), 30, o);
    spinners.stop();

    INFO("first error " << test::describe(r.first_error));
    CAPTURE(r.ran_during_write,
            r.wrong,
            r.create_errors,
            r.disable_errors,
            r.create_timeouts,
            r.disable_timeouts,
            r.created);
    CHECK(r.ran_during_write == 0);
    CHECK(r.wrong == 0);
    CHECK(r.create_errors == 0);
    CHECK(r.disable_errors == 0);
    CHECK(r.create_timeouts == 0);
    CHECK(r.disable_timeouts == 0);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop no deadlock with malloc-hammering threads", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    std::atomic<std::uint64_t> rounds {0};
    spin_workers               workers;
    workers.spawn(4, [&](const std::atomic<bool> &stop) {
        std::size_t size = 16;
        while (!stop.load(std::memory_order_relaxed)) {
            void *volatile p = std::malloc(size);
            if (p != nullptr) {
                static_cast<volatile char *>(p)[0] = 1;
            }
            std::free(p);
            size = size >= 65536 ? 16 : size * 2;
            rounds.fetch_add(1, std::memory_order_relaxed);
        }
    });
    wait_for([&] { return rounds.load() >= 4000; });

    const auto start    = std::chrono::steady_clock::now();
    int        failures = 0;
    for (int i = 0; i < 100; ++i) {
        auto h = ret43_hook::create(code.as<int()>(), &seven);
        if (!h) {
            ++failures;
            continue;
        }
        if (code.as<int()>()() != 7) {
            ++failures;
        }
        h->reset();
    }
    const auto elapsed = std::chrono::steady_clock::now() - start;
    workers.stop();

    CHECK(failures == 0);
    // A deadlock would hang for good; the bound only has to separate that from slow progress.
    CHECK(elapsed < 30s * time_scale());
}

#ifdef SHNG_TEST_INTERNALS
TEST_CASE("signal_stop sample tells a libc-internal block from an application block", "[threads]") {
    namespace fz  = shng::detail::freeze;
    const int sig = SIGRTMIN;
    sigset_t  rt;
    sigemptyset(&rt);
    for (int s = SIGRTMIN; s <= SIGRTMAX; ++s) {
        sigaddset(&rt, s);
    }
    std::array<int, 2> fds {-1, -1};
    REQUIRE(::pipe2(fds.data(), O_CLOEXEC) == 0);
    const fd_guard read_end {fds.at(0)};

    std::atomic<pid_t> free_tid {0};
    std::atomic<pid_t> app_tid {0};
    std::atomic<pid_t> sleep_tid {0};
    std::atomic<pid_t> raw_tid {0};
    spin_workers       workers;
    workers.spawn(1, [&](const std::atomic<bool> &stop) -> void {
        free_tid.store(current_tid());
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });
    workers.spawn(1, [&](const std::atomic<bool> &stop) -> void {
        pthread_sigmask(SIG_BLOCK, &rt, nullptr);
        app_tid.store(current_tid());
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });
    workers.spawn(1, [&](const std::atomic<bool> & /*stop*/) -> void {
        pthread_sigmask(SIG_BLOCK, &rt, nullptr);
        sleep_tid.store(current_tid());
        char c = 0;
        while (::read(fds.at(0), &c, 1) < 0 && errno == EINTR) {
        }
    });
    workers.spawn(1, [&](const std::atomic<bool> &stop) -> void {
        // Every signal, the ones libc reserves for itself included, as only libc blocks them.
        const std::uint64_t all = ~std::uint64_t {0};
        syscall(SYS_rt_sigprocmask, SIG_BLOCK, &all, nullptr, sizeof(all));
        raw_tid.store(current_tid());
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });
    // Closed first on the way out, so the sleeper reads end of file and can be joined.
    const fd_guard write_end {fds.at(1)};
    wait_for([&] -> bool {
        return free_tid.load() != 0 && app_tid.load() != 0 && sleep_tid.load() != 0 &&
               raw_tid.load() != 0;
    });
    pid_t gone = 0;
    std::thread([&] -> void { gone = current_tid(); }).join();

    const auto free_s = fz::sample(free_tid.load(), sig);
    CHECK(free_s.valid);
    CHECK(!free_s.blocked);
    CHECK(!free_s.worker);

    const auto app_1 = fz::sample(app_tid.load(), sig);
    std::this_thread::sleep_for(20ms);
    const auto app_2 = fz::sample(app_tid.load(), sig);
    CHECK(app_1.valid);
    CHECK(app_2.valid);
    CHECK(app_2.blocked);
    CHECK(!app_2.internal);
    CHECK(!app_2.asleep);
    CHECK(app_2.cpu_ns > app_1.cpu_ns);

    for (int i = 0; i < 5000 && !fz::sample(sleep_tid.load(), sig).asleep; ++i) {
        std::this_thread::sleep_for(1ms);
    }
    const auto sleep_1 = fz::sample(sleep_tid.load(), sig);
    std::this_thread::sleep_for(20ms);
    const auto sleep_2 = fz::sample(sleep_tid.load(), sig);
    CHECK(sleep_1.valid);
    CHECK(sleep_2.blocked);
    CHECK(!sleep_2.internal);
    CHECK(sleep_1.asleep);
    CHECK(sleep_2.asleep);
    CHECK(sleep_2.cpu_ns == sleep_1.cpu_ns);

    const auto raw_s = fz::sample(raw_tid.load(), sig);
    CHECK(raw_s.valid);
    CHECK(raw_s.blocked);
    CHECK(raw_s.internal);

    CHECK(!fz::sample(gone, sig).valid);
}
#endif

TEST_CASE("signal_stop waits for a thread inside a libc-internal block", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    std::atomic<bool> blocked {false};
    std::atomic<bool> unblock {false};
    std::atomic<bool> unblocked {false};
    spin_workers      workers;
    workers.spawn(1, [&](const std::atomic<bool> &stop) -> void {
        // Every signal, the ones libc reserves for itself included, as only libc blocks them.
        const std::uint64_t all = ~std::uint64_t {0};
        std::uint64_t       old = 0;
        syscall(SYS_rt_sigprocmask, SIG_BLOCK, &all, &old, sizeof(all));
        blocked.store(true);
        while (!unblock.load(std::memory_order_relaxed) && !stop.load(std::memory_order_relaxed)) {
        }
        syscall(SYS_rt_sigprocmask, SIG_SETMASK, &old, nullptr, sizeof(old));
        unblocked.store(true);
        while (!stop.load(std::memory_order_relaxed)) {
        }
    });
    wait_for([&] -> bool { return blocked.load(); });

    const int timeout_ms = 300 * time_scale();
    options   o;
    o.freeze_timeout_ms = timeout_ms;
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;

    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    // The deadline is counted in whole milliseconds.
    CHECK(elapsed >= std::chrono::milliseconds {timeout_ms - 1});
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);

    unblock.store(true);
    wait_for([&] -> bool { return unblocked.load(); });
    o.freeze_timeout_ms = 1000 * time_scale();
    auto again          = ret43_hook::create(code.as<int()>(), &seven, o);
    INFO("error " << (again ? 0 : static_cast<int>(again.error().code)));
    CHECK((again.has_value() && code.as<int()>()() == 7));
    if (again) {
        again->reset();
    }
    workers.stop();
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop waits for a blocked thread in an uninterruptible sleep", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    stalled_thread stalled {true};

    const int timeout_ms = 300 * time_scale();
    options   o;
    o.freeze_timeout_ms = timeout_ms;
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;
    CHECK(stalled.release());

    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    // The deadline is counted in whole milliseconds.
    CHECK(elapsed >= std::chrono::milliseconds {timeout_ms - 1});
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop goes on without a sleeping thread that blocks the signal", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    std::array<int, 2> fds {-1, -1};
    REQUIRE(::pipe2(fds.data(), O_CLOEXEC) == 0);
    const fd_guard read_end {fds.at(0)};

    std::atomic<pid_t> tid {0};
    spin_workers       workers;
    workers.spawn(1, [&](const std::atomic<bool> & /*stop*/) -> void {
        const sigset_t set = rt_set();
        pthread_sigmask(SIG_BLOCK, &set, nullptr);
        tid.store(current_tid());
        char c = 0;
        while (::read(fds.at(0), &c, 1) < 0 && errno == EINTR) {
        }
    });
    // Closed first on the way out, so the sleeper reads end of file and can be joined.
    const fd_guard write_end {fds.at(1)};
    wait_for([&] -> bool { return tid.load() != 0; });
    for (int i = 0; i < 5000 && task_state(tid.load()) != 'S'; ++i) {
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE(task_state(tid.load()) == 'S');

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const bool hooked   = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }

    INFO("error " << (h ? 0 : static_cast<int>(h.error().code)));
    CHECK(hooked);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop leaves an io_uring worker alone", "[threads]") {
    utsname u {};
    REQUIRE(::uname(&u) == 0);
    if (!release_at_least(u.release, 5, 12)) {
        SKIP("io-wq workers are kernel threads outside /proc/self/task before Linux 5.12 (release "
             << u.release << ")");
    }
    uring_reader reader;
    if (reader.result() < 0) {
        SKIP("io_uring_setup fails with errno " << -reader.result());
    }
    REQUIRE(reader.result() == 0);
    for (int i = 0; i < 5000 && !has_kernel_worker(); ++i) {
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE(has_kernel_worker());

    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const bool hooked   = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }
    reader.stop();

    INFO("error " << (h ? 0 : static_cast<int>(h.error().code)));
    CHECK(hooked);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop goes on without a thread that keeps the signal blocked", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);

    std::atomic<bool>          blocked {false};
    std::atomic<std::uint64_t> spins {0};
    spin_workers               workers;
    workers.spawn(1, [&](const std::atomic<bool> &stop) {
        sigset_t set;
        sigemptyset(&set);
        for (int sig = SIGRTMIN; sig <= SIGRTMAX; ++sig) {
            sigaddset(&set, sig);
        }
        pthread_sigmask(SIG_BLOCK, &set, nullptr);
        blocked.store(true);
        while (!stop.load(std::memory_order_relaxed)) {
            spins.fetch_add(1, std::memory_order_relaxed);
        }
        // An instance of the stop signal left pending here would take its default action,
        // which ends the process, once unblocked.
        pthread_sigmask(SIG_UNBLOCK, &set, nullptr);
    });
    wait_for([&] { return blocked.load(); });

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;
    const bool hooked   = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }
    const auto spins_after = spins.load();
    std::this_thread::sleep_for(20ms);
    const bool still_spinning = spins.load() > spins_after;
    workers.stop();

    INFO("error " << (h ? 0 : static_cast<int>(h.error().code)));
    CHECK(hooked);
    // The freeze left the thread once it had used the CPU threshold, not at the freeze timeout.
    CHECK(elapsed < 500ms * time_scale());
    CHECK(still_spinning);
    CHECK(code.as<int()>()() == 43);
}

namespace {
    /// Runs `body` in a forked child `runs` times; each child must exit 0.
    template<class Body>
    void in_children(int runs, Body body) {
        for (int run = 0; run < runs; ++run) {
            const pid_t child = fork();
            REQUIRE(child >= 0);
            if (child == 0) {
                body();
            }
            const int status = wait_child(child);
            INFO("run " << run << " child status " << status);
            REQUIRE(status != -1);
            REQUIRE(WIFEXITED(status));
            CHECK(WEXITSTATUS(status) == 0);
        }
    }

    /// Options for the late-signal cases. The absolute form on ARM64 clobbers x16, which k_spin
    /// leaves dead. RV64 ignores it.
    auto late_options() -> options {
        options o;
        o.allow_scratch_clobber = true;
        o.freeze_timeout_ms     = 1000 * time_scale();
        return o;
    }

    using spin_hook = inline_hook<spin_fn, with_patch<stop_policies, spin_patch>>;
} // namespace

TEST_CASE("signal_stop moves a thread that took the signal after the freeze", "[threads]") {
    // The signal interrupts the worker at a mapped address only when it lands past the loop's
    // first instruction, so the child runs several times.
    in_children(5, [] { late_signal_child<spin_hook>(late_options(), &current_tid); });
}

#ifdef SHNG_TEST_INTERNALS
// join_memory recognises the parked thread with the freeze's own sample().
TEST_CASE("signal_stop parks a thread that takes its late signal during the next freeze",
          "[threads]") {
    using join_hook =
        inline_hook<spin_fn, with_memory<with_patch<stop_policies, spin_patch>, join_memory>>;
    in_children(3, [] { late_join_child<join_hook>(late_options(), &current_tid); });
}
#endif

TEST_CASE("signal_stop moves a late thread through every freeze kept since it was left",
          "[threads]") {
    in_children(3, [] { late_composition_child<spin_hook>(late_options(), &current_tid); });
}

namespace {
    using fork_hook = inline_hook<int(), with_memory<stop_policies, fork_memory>>;
} // namespace

TEST_CASE("signal_stop gives back the signal it holds in a child forked mid-freeze", "[threads]") {
    in_children(1,
                [] { fork_mid_freeze_child<fork_hook>(late_options(), &stop_signal_given_back); });
}

TEST_CASE("signal_stop leaves the freeze lock free in a child forked mid-freeze", "[threads]") {
    in_children(1, [] {
        fork_mid_freeze_child<fork_hook>(late_options(), &first_freeze_succeeds<ret43_hook>);
    });
}

namespace {
    /// A thread that blocks every real-time signal for good and sleeps on a pipe. drain() has it
    /// take every queued real-time signal with sigtimedwait; wake() ends it.
    class blocked_sleeper {
      public:
        blocked_sleeper() {
            REQUIRE(::pipe2(fds_.data(), O_CLOEXEC) == 0);
            thread_ = std::thread([this]() -> void { run(); });
            wait_for([&]() -> bool { return tid_.load() != 0; });
            for (int i = 0; i < 5000 && task_state(tid_.load()) != 'S'; ++i) {
                std::this_thread::sleep_for(1ms);
            }
            REQUIRE(task_state(tid_.load()) == 'S');
        }
        blocked_sleeper(const blocked_sleeper &)                     = delete;
        auto operator=(const blocked_sleeper &) -> blocked_sleeper & = delete;
        blocked_sleeper(blocked_sleeper &&)                          = delete;
        auto operator=(blocked_sleeper &&) -> blocked_sleeper &      = delete;
        ~blocked_sleeper() {
            wake();
            ::close(fds_.at(0));
            ::close(fds_.at(1));
        }

        /// How many instances of a freeze's signal the thread had queued, which it takes with
        /// sigtimedwait; it keeps the signals blocked and sleeps again.
        auto drain() -> int {
            drained_.store(-1);
            command('d');
            for (int i = 0; i < 5000 && drained_.load() < 0; ++i) {
                std::this_thread::sleep_for(1ms);
            }
            return drained_.load();
        }

        /// Lets the thread end and joins it.
        void wake() {
            if (thread_.joinable()) {
                command('q');
                thread_.join();
            }
        }

      private:
        void command(char c) { [[maybe_unused]] const ssize_t sent = ::write(fds_.at(1), &c, 1); }

        void run() {
            const sigset_t set = rt_set();
            pthread_sigmask(SIG_BLOCK, &set, nullptr);
            tid_.store(current_tid());
            for (;;) {
                char       c = 0;
                const auto n = ::read(fds_.at(0), &c, 1);
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                if (n != 1 || c != 'd') {
                    return;
                }
                int       count = 0;
                siginfo_t info {};
                timespec  none {};
                while (sigtimedwait(&set, &info, &none) > 0) {
                    count += static_cast<int>(info.si_code == SI_QUEUE && info.si_pid == getpid());
                }
                drained_.store(count);
            }
        }

        std::array<int, 2> fds_ {-1, -1};
        std::atomic<pid_t> tid_ {0};
        std::atomic<int>   drained_ {0};
        std::thread        thread_;
    };
} // namespace

TEST_CASE("signal_stop does not queue a second signal to a thread that still holds one",
          "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    blocked_sleeper sleeper;

    // Three freezes with maps, each of which goes on without the sleeper and keeps its maps for
    // it. A second instance would make it take the second freeze's maps twice.
    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto h              = ret43_hook::create(code.as<int()>(), &seven, o);
    REQUIRE(h.has_value());
    const auto off = h->disable();
    INFO("disable " << test::describe(off));
    REQUIRE(off.has_value());
    const auto on = h->enable();
    INFO("enable " << test::describe(on));
    REQUIRE(on.has_value());
    const int held = sleeper.drain();
    h->reset();

    CHECK(held == 1);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop gives the signal back once no thread holds a late one", "[threads]") {
    const int sig = stop_signal();
    REQUIRE(sig != 0);
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    blocked_sleeper sleeper;

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto h              = ret43_hook::create(code.as<int()>(), &seven, o);
    REQUIRE(h.has_value());
    // The sleeper was left behind with the signal queued, so the handler stays.
    struct sigaction kept {};
    REQUIRE(sigaction(sig, nullptr, &kept) == 0);
    CHECK((kept.sa_flags & SA_SIGINFO) != 0);
    h->reset();

    sleeper.wake();
    auto again = ret43_hook::create(code.as<int()>(), &seven, o);
    REQUIRE(again.has_value());
    again->reset();

    struct sigaction now {};
    REQUIRE(sigaction(sig, nullptr, &now) == 0);
    CHECK((now.sa_flags & SA_SIGINFO) == 0);
    CHECK(now.sa_handler == SIG_DFL);
}

TEST_CASE("signal_stop gives the signal back once a thread took its signal in sigtimedwait",
          "[threads]") {
    const int sig = stop_signal();
    REQUIRE(sig != 0);
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    blocked_sleeper sleeper;

    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    auto h              = ret43_hook::create(code.as<int()>(), &seven, o);
    REQUIRE(h.has_value());
    h->reset();
    struct sigaction kept {};
    REQUIRE(sigaction(sig, nullptr, &kept) == 0);
    REQUIRE((kept.sa_flags & SA_SIGINFO) != 0);
    CHECK(sleeper.drain() == 1);

    // The sleeper holds nothing now and still blocks the signal, so the next freeze drops what
    // was kept for it. With no maps, that freeze keeps nothing of its own.
    const auto frozen = threads::linux_signal_stop<>::run_frozen<memory::posix_mprotect>(
        {},
        []() -> std::expected<void, error> { return {}; },
        o);
    REQUIRE(frozen.has_value());

    struct sigaction now {};
    REQUIRE(sigaction(sig, nullptr, &now) == 0);
    CHECK((now.sa_flags & SA_SIGINFO) == 0);
    CHECK(now.sa_handler == SIG_DFL);
}

TEST_CASE("signal_stop retries when a thread takes the signal and then blocks it", "[threads]") {
    const int sig = stop_signal();
    REQUIRE(sig != 0);
    // The first pass finds the waiter not blocking the signal, then its sigwaitinfo takes the
    // signal, and it never reaches the handler. Only a fresh pass, which finds it blocking the
    // signal, can go on without it.
    sigwait_thread waiter(sig, &current_tid);
    wait_for([&]() -> bool { return !blocks_signal(waiter.tid(), sig); });

    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    options o;
    o.freeze_timeout_ms = 1000 * time_scale();
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;
    const bool hooked   = h.has_value() && code.as<int()>()() == 7;
    if (h) {
        h->reset();
    }
    waiter.stop();

    INFO("error " << (h ? 0 : static_cast<int>(h.error().code)));
    CHECK(waiter.taken() == 1);
    CHECK(hooked);
    // A retry costs settle graces and a back-off, not the freeze timeout.
    CHECK(elapsed < 500ms * time_scale());
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop fails cleanly when a thread cannot take the signal", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    stalled_thread stalled;

    options o;
    o.freeze_timeout_ms = 100;
    const auto start    = std::chrono::steady_clock::now();
    auto       h        = ret43_hook::create(code.as<int()>(), &seven, o);
    const auto elapsed  = std::chrono::steady_clock::now() - start;

    // The stop signal still queued for the thread would kill the process once it wakes, unless
    // the freeze discarded it.
    CHECK(stalled.release());
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    CHECK(elapsed < 2s * time_scale());
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
    CHECK(code.as<int()>()() == 43);
}

TEST_CASE("signal_stop freeze failure is not retried with the next form", "[threads]") {
    auto short_code = test::make_code(k_short43);
    auto long_code  = test::make_code(k_ret43);
    REQUIRE(short_code.address() != 0);
    REQUIRE(long_code.address() != 0);

    stalled_thread stalled;

    const int timeout_ms = 300 * time_scale();
    options   o;
    o.freeze_timeout_ms     = timeout_ms;
    o.allow_scratch_clobber = true;
    const auto short_hook =
        retry_hook::create(short_code_entry<int()>(short_code.address()), &seven, o);
    // Every form analyses on the long target, so a retry would freeze once per form.
    const auto start     = std::chrono::steady_clock::now();
    const auto long_hook = retry_hook::create(long_code.as<int()>(), &seven, o);
    const auto elapsed   = std::chrono::steady_clock::now() - start;
    CHECK(stalled.release());

    REQUIRE_FALSE(short_hook.has_value());
    INFO(test::describe(short_hook));
    CHECK(short_hook.error().code == errc::thread_freeze_failed);
    CHECK(short_hook.error().attempt_count == 0);
    REQUIRE_FALSE(long_hook.has_value());
    INFO(test::describe(long_hook));
    CHECK(long_hook.error().code == errc::thread_freeze_failed);
    CHECK(long_hook.error().attempt_count == 0);
    // One freeze takes just under the timeout; two take just under twice it.
    CHECK(elapsed < std::chrono::milliseconds {timeout_ms * 3 / 2});
    CHECK(short_code_entry<int()>(short_code.address())() == 43);
    CHECK(long_code.as<int()>()() == 43);
}

TEST_CASE("signal_stop leaves host handlers alone", "[threads]") {
    struct sigaction host {};
    host.sa_sigaction = &host_handler;
    host.sa_flags     = SA_SIGINFO;
    sigemptyset(&host.sa_mask);
    struct sigaction saved {};
    REQUIRE(sigaction(SIGRTMIN, &host, &saved) == 0);
    g_host_calls.store(0);
    const auto before = rt_dispositions();

    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    std::atomic<std::uint64_t> calls {0};
    spin_workers               workers;
    workers.spawn(2, [&](const std::atomic<bool> &stop) {
        while (!stop.load(std::memory_order_relaxed)) {
            calls.fetch_add(1, std::memory_order_relaxed);
        }
    });
    wait_for([&] { return calls.load() >= 1000; });

    auto       h       = ret43_hook::create(code.as<int()>(), &seven);
    const bool created = h.has_value();
    if (h) {
        h->reset();
    }
    workers.stop();
    const auto after = rt_dispositions();

    struct sigaction now {};
    sigaction(SIGRTMIN, nullptr, &now);
    sigaction(SIGRTMIN, &saved, nullptr);

    CHECK(created);
    CHECK(now.sa_sigaction == &host_handler);
    CHECK((now.sa_flags & SA_SIGINFO) != 0);
    CHECK(g_host_calls.load() == 0);
    REQUIRE(after.size() == before.size());
    for (std::size_t i = 0; i < before.size(); ++i) {
        CHECK(after[i].handler == before[i].handler);
        CHECK(after[i].flags == before[i].flags);
    }
}

TEST_CASE("signal_stop fails when no signal is free", "[threads]") {
    using far_hook =
        inline_hook<int(), with_threads<default_policies, threads::linux_signal_stop<1000>>>;
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    const auto before = bytes_at(code.address(), k_ret43.size());

    auto h = far_hook::create(code.as<int()>(), &seven);

    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::thread_freeze_failed);
    CHECK(bytes_at(code.address(), k_ret43.size()) == before);
}

namespace {
    /// True once /proc reports `tid` of this process as a zombie.
    auto is_zombie(pid_t tid) -> bool {
        return task_state(tid) == 'Z';
    }

    std::atomic<std::uint64_t> g_child_spins {0};

    void *spin_forever(void * /*arg*/) {
        for (;;) {
            g_child_spins.fetch_add(1, std::memory_order_relaxed);
        }
    }

    pid_t g_leader = 0;

    /// Waits until the leader of this (child) process is a zombie, or exits 2.
    void await_zombie_leader() {
        for (int i = 0; i < 5000 && !is_zombie(g_leader); ++i) {
            usleep(1000);
        }
        if (!is_zombie(g_leader)) {
            _exit(2);
        }
    }

    /// Forks. The child starts a spinner and `body` on new threads, then its main thread exits,
    /// leaving the leader a zombie; `body` ends the child with _exit. Returns the child's wait
    /// status, or -1 if it did not finish.
    auto run_after_leader_exit(void *(*body)(void *)) -> int {
        const pid_t child = fork();
        if (child < 0) {
            return -1;
        }
        if (child == 0) {
            g_leader = getpid();
            pthread_t spinner {};
            pthread_t worker {};
            if (pthread_create(&spinner, nullptr, &spin_forever, nullptr) != 0 ||
                pthread_create(&worker, nullptr, body, nullptr) != 0) {
                _exit(4);
            }
            // pthread_exit would force-unwind through Catch2's catch (...) and abort; the raw
            // exit ends only this thread, leaving the leader a zombie the same way.
            syscall(SYS_exit, 0);
        }
        return wait_child(child);
    }

    /// Exits 0 only if a default-policy hook installs, runs and comes off.
    void *hook_after_leader_exit(void * /*arg*/) {
        await_zombie_leader();
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        auto h = inline_hook<int()>::create(code.as<int()>(), &seven);
        if (!h || code.as<int()>()() != 7) {
            _exit(1);
        }
        if (!h->disable() || code.as<int()>()() != 43) {
            _exit(1);
        }
        _exit(0);
    }

    /// Writes `bytes` over `code` with linux_proc_self_mem and reads them back.
    auto proc_mem_roundtrip(const test::code_buffer &code, std::span<const std::uint8_t> bytes)
        -> bool {
        if (!memory::linux_proc_self_mem::write(code.address(), bytes)) {
            return false;
        }
        return std::memcmp(reinterpret_cast<const void *>(code.address()),
                           bytes.data(),
                           bytes.size()) == 0;
    }

    constexpr std::array<std::uint8_t, 4> k_marker {0xDE, 0xAD, 0xBE, 0xEF};

    /// Exits 0 only if a linux_proc_self_mem write lands.
    void *proc_mem_after_leader_exit(void * /*arg*/) {
        await_zombie_leader();
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        _exit(proc_mem_roundtrip(code, k_marker) ? 0 : 1);
    }
} // namespace

TEST_CASE("signal_stop ignores a zombie thread-group leader", "[threads]") {
    const int status = run_after_leader_exit(&hook_after_leader_exit);
    INFO("child status " << status);
    REQUIRE(status != -1);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

TEST_CASE("proc_self_mem writes after the leader exits", "[threads]") {
    const int status = run_after_leader_exit(&proc_mem_after_leader_exit);
    INFO("child status " << status);
    REQUIRE(status != -1);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

TEST_CASE("proc_self_mem descriptor outlives the thread that opened it", "[threads]") {
    const pid_t child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        // The forked child owns no descriptor yet, so prepare() on the helper opens it.
        pid_t opener = 0;
        std::thread([&] {
            opener = static_cast<pid_t>(syscall(SYS_gettid));
            memory::linux_proc_self_mem::prepare();
        }).join();
        std::array<char, 64> path {};
        std::snprintf(path.data(), path.size(), "/proc/self/task/%d", static_cast<int>(opener));
        for (int i = 0; i < 5000 && ::access(path.data(), F_OK) == 0; ++i) {
            usleep(1000);
        }
        if (::access(path.data(), F_OK) == 0) {
            _exit(2);
        }
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        _exit(proc_mem_roundtrip(code, k_marker) ? 0 : 1);
    }
    const int status = wait_child(child);
    INFO("child status " << status);
    REQUIRE(status != -1);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

namespace {
    std::atomic<bool> g_installer_ready {false};
    std::atomic<bool> g_cancel_pending {false};
    std::atomic<bool> g_installed {false};
    std::uintptr_t    g_cancel_target = 0;

    /// Enables cancellation in prepare(), which runs right before the freeze and after the
    /// hook's analysis, so the pending cancel can only act inside the freeze or after it.
    struct cancel_enabling_memory : default_policies::memory {
        static void prepare() {
            default_policies::memory::prepare();
            int old = 0;
            pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &old);
        }
    };

    using cancel_hook = inline_hook<int(), with_memory<default_policies, cancel_enabling_memory>>;

    std::optional<cancel_hook> g_cancel_hook;

    /// Creates a hook with a cancellation pending but disabled until the policy's prepare(),
    /// then reaches a cancellation point where the cancel must land.
    void *install_with_pending_cancel(void * /*arg*/) {
        int old = 0;
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old);
        g_installer_ready.store(true);
        while (!g_cancel_pending.load()) {
            usleep(100);
        }
        auto h = cancel_hook::create(reinterpret_cast<int (*)()>(g_cancel_target), &seven);
        if (h) {
            g_cancel_hook.emplace(std::move(*h));
            g_installed.store(true);
        }
        pthread_testcancel();
        return nullptr;
    }

    template<class Pred>
    auto child_wait(Pred pred) -> bool {
        for (int i = 0; i < 5000 && !pred(); ++i) {
            usleep(1000);
        }
        return pred();
    }
} // namespace

TEST_CASE("signal_stop finishes a freeze its thread is cancelled in", "[threads]") {
    const pid_t child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        auto code = test::make_code(k_ret43);
        if (code.address() == 0) {
            _exit(3);
        }
        g_cancel_target = code.address();
        pthread_t spinner {};
        pthread_t installer {};
        if (pthread_create(&spinner, nullptr, &spin_forever, nullptr) != 0 ||
            pthread_create(&installer, nullptr, &install_with_pending_cancel, nullptr) != 0) {
            _exit(4);
        }
        if (!child_wait([] { return g_installer_ready.load(); })) {
            _exit(5);
        }
        pthread_cancel(installer);
        g_cancel_pending.store(true);
        void *ret = nullptr;
        pthread_join(installer, &ret);
        if (ret != PTHREAD_CANCELED) {
            _exit(6);
        }
        if (!g_installed.load()) {
            _exit(7);
        }
        const auto before = g_child_spins.load();
        if (!child_wait([&] { return g_child_spins.load() > before; })) {
            _exit(8);
        }
        g_cancel_hook.reset();
        auto h = inline_hook<int()>::create(code.as<int()>(), &seven);
        if (!h || code.as<int()>()() != 7) {
            _exit(9);
        }
        if (!h->disable() || code.as<int()>()() != 43) {
            _exit(10);
        }
        _exit(0);
    }
    const int status = wait_child(child);
    INFO("child status " << status);
    REQUIRE(status != -1);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

TEST_CASE("concurrent installs from two threads", "[threads]") {
    std::array codes {test::make_code(k_ret43), test::make_code(k_ret43)};
    REQUIRE(codes[0].address() != 0);
    REQUIRE(codes[1].address() != 0);

    std::array<std::atomic<int>, 2> installed {};
    std::array<std::atomic<int>, 2> wrong {};
    std::atomic<int>                ready {0};
    auto                            installer = [&](std::size_t k) {
        auto *fn = codes[k].as<int()>();
        ready.fetch_add(1);
        wait_for([&] { return ready.load() == 2; });
        for (int i = 0; i < 100; ++i) {
            auto h = ret43_hook::create(fn, &seven);
            if (!h) {
                continue;
            }
            installed[k].fetch_add(1);
            if (fn() != 7) {
                wrong[k].fetch_add(1);
            }
            h->reset();
            if (fn() != 43) {
                wrong[k].fetch_add(1);
            }
        }
    };
    std::thread a(installer, 0);
    std::thread b(installer, 1);
    a.join();
    b.join();

    CHECK(installed[0].load() == 100);
    CHECK(installed[1].load() == 100);
    CHECK(wrong[0].load() == 0);
    CHECK(wrong[1].load() == 0);
}

TEST_CASE("install times out on a freeze lock held by another thread - threads", "[threads]") {
    auto code = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *target = code.as<int()>();

    // Holds the freeze lock on another thread; gives it up after 3 s (scaled) at the latest, so an
    // install that ignores the timeout fails the checks below instead of hanging.
    std::atomic<bool> held {false};
    std::atomic<bool> release {false};
    std::thread       holder([&] {
        detail::freeze_lock_acquire();
        held.store(true);
        const auto give_up = std::chrono::steady_clock::now() + 3s * time_scale();
        while (!release.load() && std::chrono::steady_clock::now() < give_up) {
            std::this_thread::sleep_for(1ms);
        }
        detail::freeze_lock_release();
    });
    while (!held.load()) {
        std::this_thread::yield();
    }

    options o;
    o.lock_timeout_ms  = 100;
    const auto start   = std::chrono::steady_clock::now();
    auto       hook    = ret43_hook::create(target, &seven, o);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    release.store(true);
    holder.join();

    REQUIRE_FALSE(hook.has_value());
    CHECK(hook.error().code == errc::thread_freeze_failed);
    CHECK(elapsed < 1s * time_scale());
    CHECK(std::memcmp(reinterpret_cast<const void *>(code.address()),
                      k_ret43.data(),
                      k_ret43.size()) == 0);
    CHECK(target() == 43);
}

#ifdef SHNG_ARCH_RV64
TEST_CASE("RV64 thread between the patch's AUIPC and JALR goes back to the target on disable",
          "[threads]") {
    using hook_t = inline_hook<int(int), with_patch<stop_policies, patch::rel32_only>>;
    auto code    = test::make_code(k_ret43);
    REQUIRE(code.address() != 0);
    auto *fn = code.as<int(int)>();

    // With the destination at target + 4, the patch is `AUIPC t1, 0; JALR x0, 4(t1)`, whose
    // JALR jumps to itself: a thread that enters the target stays at target + 4 with only the
    // AUIPC run.
    auto h = hook_t::create(fn, reinterpret_cast<int (*)(int)>(code.address() + 4));
    REQUIRE(h.has_value());

    std::atomic<bool> entered {false};
    std::atomic<int>  result {-1};
    std::thread       worker([&] {
        entered.store(true);
        result.store(fn(0));
    });
    wait_for([&] { return entered.load(); });
    // Long enough that the worker sits on the JALR when it is frozen.
    std::this_thread::sleep_for(50ms);

    const auto off = h->disable();
    if (!off) {
        // The worker still spins on the JALR. Writing the original bytes back over the RWX
        // buffer lets it leave the loop and return, so the join below cannot hang.
        std::memcpy(reinterpret_cast<void *>(code.address()), k_ret43.data(), k_ret43.size());
        os::flush_icache(code.address(), k_ret43.size());
    }
    worker.join();

    REQUIRE(off.has_value());
    // 43 only if the worker was sent back to the target; resumed at target + 4 in the original
    // code it would skip `li a0, 42` and return 0 + 1.
    CHECK(result.load() == 43);
    CHECK(fn(0) == 43);
}
#endif

#ifdef SHNG_ARCH_ARM32
namespace {
    constinit std::atomic<std::uintptr_t> g_sampled_pc {0};
    constinit std::atomic<std::uint32_t>  g_sampled_cpsr {0};
    constinit std::atomic<int>            g_samples {0};

    void record_pc(int /*sig*/, siginfo_t * /*info*/, void *ctx) {
        const auto *uc = static_cast<const ucontext_t *>(ctx);
        g_sampled_pc.store(uc->uc_mcontext.arm_pc);
        g_sampled_cpsr.store(uc->uc_mcontext.arm_cpsr);
        g_samples.fetch_add(1);
    }

    constexpr std::uint32_t k_cpsr_thumb = 1U << 5;

    /// ITSTATE from `cpsr`: IT[1:0] in bits 26:25, IT[7:2] in bits 15:10.
    auto itstate(std::uint32_t cpsr) -> std::uint32_t {
        return ((cpsr >> 25) & 3U) | (((cpsr >> 10) & 0x3FU) << 2);
    }

    struct pc_sample {
        std::uintptr_t pc;
        std::uint32_t  cpsr;
    };

    /// Records where a thread is, from the context SIGUSR2 interrupts it with. The handler is
    /// installed while the sampler lives.
    class pc_sampler {
      public:
        pc_sampler() {
            struct sigaction sa {};
            sa.sa_sigaction = &record_pc;
            sa.sa_flags     = SA_SIGINFO | SA_RESTART;
            sigemptyset(&sa.sa_mask);
            REQUIRE(sigaction(SIGUSR2, &sa, &saved_) == 0);
        }
        pc_sampler(const pc_sampler &)                     = delete;
        auto operator=(const pc_sampler &) -> pc_sampler & = delete;
        pc_sampler(pc_sampler &&)                          = delete;
        auto operator=(pc_sampler &&) -> pc_sampler &      = delete;
        ~pc_sampler() { sigaction(SIGUSR2, &saved_, nullptr); }

        static auto sample(std::thread &t) -> pc_sample {
            const int before = g_samples.load();
            pthread_kill(t.native_handle(), SIGUSR2);
            wait_for([&] { return g_samples.load() != before; });
            return {.pc = g_sampled_pc.load(), .cpsr = g_sampled_cpsr.load()};
        }

      private:
        struct sigaction saved_ {};
    };

    /// Raises `flag` and joins `worker` on destruction.
    class thread_releaser {
      public:
        thread_releaser(volatile std::uint8_t *flag, std::thread *worker)
            : flag_(flag),
              worker_(worker) {}
        thread_releaser(const thread_releaser &)                     = delete;
        auto operator=(const thread_releaser &) -> thread_releaser & = delete;
        thread_releaser(thread_releaser &&)                          = delete;
        auto operator=(thread_releaser &&) -> thread_releaser &      = delete;
        ~thread_releaser() {
            *flag_ = 1;
            if (worker_->joinable()) {
                worker_->join();
            }
        }

      private:
        volatile std::uint8_t *flag_;
        std::thread           *worker_;
    };

    /// A T32 loop the absolute patch steals whole, spinning while the byte r2 points at is 0.
    struct thumb_loop {
        std::span<const std::uint8_t> code;
        /// Offset of the instruction placed at the start of a page, where the freeze can find
        /// the thread besides the loop's head.
        std::size_t split;
        std::size_t stolen;
        /// Bytes from the trampoline's start to the end of the relocated loop.
        std::size_t tramp_loop;
        /// Offset of the instruction inside an IT block, in the original and in the trampoline
        /// alike, or 0 for none.
        std::size_t in_it;
    };

    /// The thread is inside [base, base + size), still in Thumb state, and inside the IT block
    /// exactly when it is on the instruction there.
    void
        check_sample(const pc_sample &s, std::uintptr_t base, std::size_t size, std::size_t in_it) {
        INFO("pc " << std::hex << s.pc << " base " << base << " cpsr " << s.cpsr);
        CHECK(s.pc >= base);
        CHECK(s.pc < base + size);
        CHECK((s.cpsr & k_cpsr_thumb) != 0);
        CHECK((itstate(s.cpsr) != 0) == (in_it != 0 && s.pc == base + in_it));
    }

    /// Hooks `l` while a thread spins in it: enable moves the thread into the trampoline, and
    /// disable moves it back, each time in Thumb state.
    void check_thumb_loop_remap(const thumb_loop &l) {
        using hook_t = inline_hook<spin_fn, with_patch<stop_policies, patch::abs_only>>;

        const std::size_t         page = os::info().page_size;
        std::vector<std::uint8_t> bytes(2 * page);
        for (std::size_t i = 0; i < bytes.size(); i += 2) {
            // udf #0
            bytes[i]     = 0x00;
            bytes[i + 1] = 0xDE;
        }
        std::ranges::copy(l.code, bytes.begin() + static_cast<std::ptrdiff_t>(page - l.split));
        const auto buf = test::make_code(bytes);
        REQUIRE(buf.address() != 0);
        const std::uintptr_t at = buf.address() + page - l.split;
        auto *const          fn = reinterpret_cast<spin_fn *>(at | 1U);

        const pc_sampler      sampler;
        volatile std::uint8_t flag {0};
        std::atomic<bool>     entered {false};
        std::atomic<int>      result {0};
        std::thread           worker([&] {
            entered.store(true);
            result.store(call_spin(fn, &flag));
        });
        // Lets the worker leave the loop however the checks below end.
        const thread_releaser release {&flag, &worker};
        wait_for([&] { return entered.load(); });
        // Long enough that the worker sits in the loop when it is first frozen.
        std::this_thread::sleep_for(50ms);

        for (int round = 0; round < 8; ++round) {
            CAPTURE(round);
            auto h = hook_t::create(fn, &spin_seven);
            REQUIRE(h.has_value());
            CHECK(h->original_bytes().size() == l.stolen);
            const auto tramp = reinterpret_cast<std::uintptr_t>(h->original());
            REQUIRE((tramp & 1U) == 1U);
            check_sample(pc_sampler::sample(worker),
                         tramp & ~std::uintptr_t {1},
                         l.tramp_loop,
                         l.in_it);

            REQUIRE(h->disable().has_value());
            check_sample(pc_sampler::sample(worker), at, l.stolen, l.in_it);
            h->reset();
        }

        flag = 1;
        worker.join();
        // 42 only if the worker left the loop in the original code it was moved back to.
        CHECK(result.load() == 42);
    }
} // namespace

TEST_CASE("ARM32 Thumb thread across the patch's halfwords moves on enable and back on disable",
          "[threads]") {
    // k_spin, with its beq.n at the start of a page: ldrb and cmp, then beq.n, each a halfword
    // of the 8-byte patch, all of them stolen; beq.n is widened to B.W in the trampoline.
    check_thumb_loop_remap(
        {.code = k_spin, .split = 4, .stolen = k_spin_stolen, .tramp_loop = 8, .in_it = 0});
}

TEST_CASE("ARM32 Thumb thread inside a stolen IT block moves on enable and back on disable",
          "[threads]") {
    // ldrb r3, [r2]; cmp r3, #0; it eq; addeq r1, #1; beq.n -12; movs r0, #42; bx lr. At a
    // 2-mod-4 address the patch is 10 bytes: nop; ldr.w pc, [pc]; .word, and it steals the loop
    // with its IT block, copied verbatim, so the ITSTATE of a thread on the addeq stays valid in
    // the copy. The addeq starts a page.
    constexpr std::array<std::uint8_t, 14>
        code {0x13, 0x78, 0x00, 0x2B, 0x08, 0xBF, 0x01, 0x31, 0xFA, 0xD0, 0x2A, 0x20, 0x70, 0x47};
    check_thumb_loop_remap({.code = code, .split = 6, .stolen = 10, .tramp_loop = 12, .in_it = 6});
}
#endif
