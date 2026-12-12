#include <cstddef>
#include <cstdint>

#include <array>
#include <atomic>
#include <dlfcn.h>
#include <expected>
#include <sys/syscall.h>
#include <sys/types.h>
#include <thread>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/got_hook.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/policy/default_policies.hpp>

namespace {
    using namespace shng;

#if defined(__linux__) && !defined(__GLIBC__)
    // musl's loader binds every PLT slot at load time and ignores -z lazy and RTLD_LAZY.
    constexpr bool k_lazy_binding = false;
#else
    constexpr bool k_lazy_binding = true;
#endif

    auto fake_getpid() -> pid_t {
        return 4242;
    }

    auto fake_getppid() -> pid_t {
        return 777;
    }

    auto fake_value() -> int {
        return 99;
    }

    // The raw syscalls bypass every GOT, so they give the real answers while a hook is installed.
    auto real_pid() -> pid_t {
        return static_cast<pid_t>(::syscall(SYS_getpid));
    }

    auto real_ppid() -> pid_t {
        return static_cast<pid_t>(::syscall(SYS_getppid));
    }

    auto load(void **slot) -> std::uintptr_t {
        return std::atomic_ref<std::uintptr_t> {*reinterpret_cast<std::uintptr_t *>(slot)}.load(
            std::memory_order_acquire);
    }

    auto prot_of(void **slot) -> os::access {
        const auto r = os::query(reinterpret_cast<std::uintptr_t>(slot));
        REQUIRE(r);
        return r->prot;
    }
} // namespace

TEST_CASE("got hook redirects the test exe's getpid", "[got]") {
    const auto exe = elf::module_base(nullptr);
    REQUIRE(exe);
    const auto found = elf::find_got(*exe, "getpid");
    REQUIRE(found);
    REQUIRE(found->count >= 1);

    std::array<os::access, elf::max_got_slots> before {};
    for (std::size_t i = 0; i < found->count; ++i) {
        before.at(i) = prot_of(found->slots.at(i));
#ifdef SHNG_TEST_FULL_RELRO
        // Full RELRO makes the GOT read-only once relocation is done.
        CHECK_FALSE(os::has(before.at(i), os::access::write));
#endif
    }

    const pid_t pid = real_pid();
    {
        auto hook = got_hook<pid_t()>::create(*exe, "getpid", &fake_getpid);
        REQUIRE(hook);
        REQUIRE(hook->slot_count() == found->count);
        CHECK(hook->enabled());

        CHECK(::getpid() == 4242);
        CHECK(hook->original()() == pid);
        for (std::size_t i = 0; i < found->count; ++i) {
            CHECK(load(found->slots.at(i)) == reinterpret_cast<std::uintptr_t>(&fake_getpid));
            CHECK(prot_of(found->slots.at(i)) == before.at(i));
        }

        hook->reset();
        CHECK_FALSE(*hook);
    }
    CHECK(::getpid() == pid);
    for (std::size_t i = 0; i < found->count; ++i) {
        CHECK(load(found->slots.at(i)) != reinterpret_cast<std::uintptr_t>(&fake_getpid));
        CHECK(prot_of(found->slots.at(i)) == before.at(i));
    }
}

TEST_CASE("lazy slot original does not re-resolve over the hook", "[got]") {
    void *lib = ::dlopen(SHNG_TEST_GOT_LAZY_LIB, RTLD_LAZY | RTLD_LOCAL);
    REQUIRE(lib != nullptr);
    auto *const call = reinterpret_cast<int (*)()>(::dlsym(lib, "got_lazy_call"));
    REQUIRE(call != nullptr);
    const auto real = reinterpret_cast<std::uintptr_t>(::dlsym(RTLD_DEFAULT, "getppid"));
    REQUIRE(real != 0);

    const auto base = elf::module_base(SHNG_TEST_GOT_LAZY_NAME);
    REQUIRE(base);
    const auto found = elf::find_got(*base, "getppid");
    REQUIRE(found);
    REQUIRE(found->count == 1);
    void **const slot  = found->slots.at(0);
    const auto   stub  = load(slot);
    const auto   prot  = prot_of(slot);
    const pid_t  ppid  = real_ppid();
    const auto   faked = reinterpret_cast<std::uintptr_t>(&fake_getppid);
    // Nothing has called getppid through this library yet, so with lazy binding the slot still
    // points at its PLT.
    REQUIRE((stub != real) == k_lazy_binding);

    {
        auto hook = got_hook<pid_t()>::create(*base, "getppid", &fake_getppid);
        REQUIRE(hook);
        CHECK(reinterpret_cast<std::uintptr_t>(hook->original()) == real);

        CHECK(call() == 777);
        CHECK(hook->original()() == ppid);
        CHECK(hook->original()() == ppid);

        CHECK(hook->enabled());
        CHECK(load(slot) == faked);
        CHECK(call() == 777);
        CHECK(prot_of(slot) == prot);

        hook->reset();
        CHECK(load(slot) == stub);
    }
    CHECK(call() == ppid);
    ::dlclose(lib);
}

TEST_CASE("missing symbol gives errc::invalid_argument", "[got]") {
    const auto exe = elf::module_base(nullptr);
    REQUIRE(exe);

    const auto found = elf::find_got(*exe, "shng_no_such_import");
    REQUIRE_FALSE(found);
    CHECK(found.error().code == errc::invalid_argument);

    const auto hook = got_hook<pid_t()>::create(*exe, "shng_no_such_import", &fake_getpid);
    REQUIRE_FALSE(hook);
    CHECK(hook.error().code == errc::invalid_argument);
}

TEST_CASE("lazy slot of an RTLD_LOCAL module resolves through its dependencies", "[got]") {
    void *lib = ::dlopen(SHNG_TEST_GOT_DEP_USER_LIB, RTLD_LAZY | RTLD_LOCAL);
    REQUIRE(lib != nullptr);
    auto *const call = reinterpret_cast<int (*)()>(::dlsym(lib, "got_dep_user_call"));
    REQUIRE(call != nullptr);
    // Found through the library's own handle, which searches its dependency, but not globally.
    const auto real = reinterpret_cast<std::uintptr_t>(::dlsym(lib, "got_dep_value"));
    REQUIRE(real != 0);
    REQUIRE(::dlsym(RTLD_DEFAULT, "got_dep_value") == nullptr);

    const auto base = elf::module_base(SHNG_TEST_GOT_DEP_USER_NAME);
    REQUIRE(base);
    const auto found = elf::find_got(*base, "got_dep_value");
    REQUIRE(found);
    REQUIRE(found->count == 1);
    void **const slot = found->slots.at(0);
    const auto   stub = load(slot);
    REQUIRE((stub != real) == k_lazy_binding);

    {
        auto hook = got_hook<int()>::create(*base, "got_dep_value", &fake_value);
        REQUIRE(hook);
        CHECK(reinterpret_cast<std::uintptr_t>(hook->original()) == real);
        CHECK(call() == 99);
        CHECK(hook->original()() == 21);
        CHECK(load(slot) == reinterpret_cast<std::uintptr_t>(&fake_value));
        hook->reset();
        CHECK(load(slot) == stub);
    }
    CHECK(call() == 21);

    // A suffix matches whole path components only.
    CHECK(elf::module_base(SHNG_TEST_GOT_DEP_NAME));
    const auto partial = elf::module_base("dep.so");
    REQUIRE_FALSE(partial);
    CHECK(partial.error().code == errc::invalid_argument);

    ::dlclose(lib);
}

TEST_CASE("bound slot of an RTLD_LOCAL module calling its own export", "[got]") {
    void *lib = ::dlopen(SHNG_TEST_GOT_SELF_NOW_LIB, RTLD_LAZY | RTLD_LOCAL);
    REQUIRE(lib != nullptr);
    auto *const call = reinterpret_cast<int (*)()>(::dlsym(lib, "got_self_now_call"));
    REQUIRE(call != nullptr);
    const auto real = reinterpret_cast<std::uintptr_t>(::dlsym(lib, "got_self_value"));
    REQUIRE(real != 0);
    REQUIRE(::dlsym(RTLD_DEFAULT, "got_self_value") == nullptr);

    const auto base = elf::module_base(SHNG_TEST_GOT_SELF_NOW_NAME);
    REQUIRE(base);
    const auto found = elf::find_got(*base, "got_self_value");
    REQUIRE(found);
    REQUIRE(found->count == 1);
    void **const slot = found->slots.at(0);
    // BIND_NOW: bound at load, to an address inside the library itself.
    REQUIRE(load(slot) == real);

    {
        auto hook = got_hook<int()>::create(*base, "got_self_value", &fake_value);
        REQUIRE(hook);
        CHECK(reinterpret_cast<std::uintptr_t>(hook->original()) == real);
        CHECK(call() == 99);
        CHECK(hook->original()() == 33);
    }
    CHECK(load(slot) == real);
    CHECK(call() == 33);
    ::dlclose(lib);
}

// RISC-V has no GLOB_DAT: its GOT slots take R_RISCV_64, as such data words do, so find_got
// cannot tell them apart there.
#ifndef SHNG_ARCH_RV64
TEST_CASE("data words that point at the symbol are not GOT slots", "[got]") {
    void *lib = ::dlopen(SHNG_TEST_GOT_DATA_LIB, RTLD_NOW | RTLD_LOCAL);
    REQUIRE(lib != nullptr);
    auto *const call    = reinterpret_cast<pid_t (*)()>(::dlsym(lib, "got_data_call"));
    auto *const fn_word = static_cast<std::uintptr_t *>(::dlsym(lib, "got_data_fn"));
    auto *const past    = static_cast<std::uintptr_t *>(::dlsym(lib, "got_data_past"));
    REQUIRE(call != nullptr);
    REQUIRE(fn_word != nullptr);
    REQUIRE(past != nullptr);
    const auto real = reinterpret_cast<std::uintptr_t>(::dlsym(RTLD_DEFAULT, "getpid"));
    const auto word = *fn_word;
    REQUIRE(word != 0);
    REQUIRE(*past == word + 1);
    REQUIRE(reinterpret_cast<pid_t (*)()>(word)() == real_pid());

    const auto base = elf::module_base(SHNG_TEST_GOT_DATA_NAME);
    REQUIRE(base);
    const auto found = elf::find_got(*base, "getpid");
    REQUIRE(found);
    for (std::size_t i = 0; i < found->count; ++i) {
        CHECK(reinterpret_cast<std::uintptr_t>(found->slots.at(i)) !=
              reinterpret_cast<std::uintptr_t>(fn_word));
        CHECK(reinterpret_cast<std::uintptr_t>(found->slots.at(i)) !=
              reinterpret_cast<std::uintptr_t>(past));
    }
    {
        auto hook = got_hook<pid_t()>::create(*base, "getpid", &fake_getpid);
        REQUIRE(hook);
        CHECK(reinterpret_cast<std::uintptr_t>(hook->original()) == real);
        CHECK(call() == 4242);
        CHECK(*fn_word == word);
        CHECK(*past == word + 1);
    }
    CHECK(call() == real_pid());
    ::dlclose(lib);
}
#endif

TEST_CASE("destination equal to the original is rejected", "[got]") {
    const auto exe = elf::module_base(nullptr);
    REQUIRE(exe);
    const auto found = elf::find_got(*exe, "getpid");
    REQUIRE(found);
    std::array<std::uintptr_t, elf::max_got_slots> before {};
    for (std::size_t i = 0; i < found->count; ++i) {
        before.at(i) = load(found->slots.at(i));
    }

    // The real getpid, as a destination that would call itself through original().
    auto *const real = reinterpret_cast<pid_t (*)()>(::dlsym(RTLD_DEFAULT, "getpid"));
    REQUIRE(real != nullptr);
    const auto hook = got_hook<pid_t()>::create(*exe, "getpid", real);
    REQUIRE_FALSE(hook);
    CHECK(hook.error().code == errc::invalid_argument);
    for (std::size_t i = 0; i < found->count; ++i) {
        CHECK(load(found->slots.at(i)) == before.at(i));
    }
    CHECK(::getpid() == real_pid());
}

TEST_CASE("threads freeze while getpid is hooked", "[got]") {
    const auto exe = elf::module_base(nullptr);
    REQUIRE(exe);
    std::atomic<bool> stop {false};
    std::thread       worker {[&stop]() -> void {
        while (!stop.load(std::memory_order_relaxed)) {
            std::this_thread::yield();
        }
    }};
    // Joins on every exit, so a failed REQUIRE does not leave the thread running.
    struct joiner {
        std::atomic<bool> &stop;
        std::thread       &thread;
        ~joiner() {
            stop.store(true, std::memory_order_relaxed);
            thread.join();
        }
    } const join {.stop = stop, .thread = worker};

    // A statically linked library imports getpid through the test exe's own GOT, so the hook
    // also redirects any pid the library asks libc for.
    auto hook = got_hook<pid_t()>::create(*exe, "getpid", &fake_getpid);
    REQUIRE(hook);
    REQUIRE(::getpid() == 4242);

    bool       ran    = false;
    const auto frozen = default_policies::threads::run_frozen<default_policies::memory>(
        {},
        [&ran]() -> std::expected<void, error> {
            ran = true;
            return {};
        },
        options {});
    CHECK(frozen);
    CHECK(ran);
    CHECK(hook->disable());
    CHECK(::getpid() == real_pid());
}
