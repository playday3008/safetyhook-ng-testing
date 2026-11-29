#include <cstddef>
#include <cstdint>

#include <array>
#include <atomic>
#include <thread>

#include <windows.h>

#include <catch2/catch_template_test_macros.hpp>
#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/memory.hpp>

#include "support/code_buffer.hpp"

namespace {
    using shng::os::access;
    namespace mem = shng::memory;

    constexpr auto rx  = access::read | access::execute;
    constexpr auto rwx = access::read | access::write | access::execute;

    auto prot_at(std::uintptr_t address) -> access {
        auto r = shng::os::query(address);
        REQUIRE(r.has_value());
        return r->prot;
    }

    using nt_protect_sig = LONG NTAPI(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);

    constinit nt_protect_sig             *g_nt_protect_original = nullptr;
    constinit std::atomic<std::uintptr_t> g_guarded_page {0};

    // Denies a protection change of the guarded page made through the current-process
    // pseudo-handle, as VMProtect's NtProtectVirtualMemory hook does for its own pages.
    auto NTAPI deny_pseudo_handle(HANDLE process, PVOID *base, PSIZE_T size, ULONG prot, PULONG old)
        -> LONG {
        const auto page  = shng::os::info().page_size;
        const auto guard = g_guarded_page.load();
        const auto lo    = reinterpret_cast<std::uintptr_t>(*base) / page * page;
        const auto hi    = reinterpret_cast<std::uintptr_t>(*base) + *size;
        if (process == GetCurrentProcess() && guard >= lo && guard < hi) {
            return static_cast<LONG>(0xC0000022); // STATUS_ACCESS_DENIED
        }
        return g_nt_protect_original(process, base, size, prot, old);
    }
} // namespace

TEMPLATE_TEST_CASE("memory policy writes RX code and restores protection",
                   "[memory]",
                   mem::win_virtual,
                   mem::win_nt,
                   mem::win_nt_fallback,
                   mem::win_write_process_memory,
                   mem::win_nt_write) {
    const std::array<std::uint8_t, 1> original {0xC3};
    auto                              code = shng::test::make_code(original);
    REQUIRE(code.address() != 0);

    const auto page = shng::os::info().page_size;
    auto       tok  = mem::win_virtual::protect(code.address(), page, rx);
    REQUIRE(tok.has_value());
    REQUIRE(prot_at(code.address()) == rx);

    const std::array<std::uint8_t, 2> patch {0x90, 0xC3};
    auto                              res = TestType::write(code.address(), patch);
    REQUIRE(res.has_value());

    const auto *bytes = reinterpret_cast<const std::uint8_t *>(code.address());
    REQUIRE(bytes[0] == 0x90);
    REQUIRE(bytes[1] == 0xC3);
    REQUIRE(prot_at(code.address()) == rx);
}

TEMPLATE_TEST_CASE("protect spanning two regions restores both",
                   "[memory]",
                   mem::win_virtual,
                   mem::win_nt,
                   mem::win_nt_fallback) {
    const auto page = shng::os::info().page_size;
    auto       base = shng::os::allocate(2 * page, access::read | access::write);
    REQUIRE(base.has_value());
    auto first = mem::win_virtual::protect(*base + page, page, access::read);
    REQUIRE(first.has_value());

    auto tok = TestType::protect(*base, 2 * page, rwx);
    REQUIRE(tok.has_value());
    REQUIRE(tok->count == 2);
    REQUIRE(prot_at(*base) == rwx);
    REQUIRE(prot_at(*base + page) == rwx);

    TestType::restore(*tok);
    REQUIRE(prot_at(*base) == (access::read | access::write));
    REQUIRE(prot_at(*base + page) == access::read);

    shng::os::free(*base, 2 * page);
}

TEST_CASE("protect over more than four regions fails", "[memory]") {
    const auto page = shng::os::info().page_size;
    auto       base = shng::os::allocate(5 * page, access::read | access::write);
    REQUIRE(base.has_value());
    for (std::size_t i = 1; i < 5; i += 2) {
        REQUIRE(mem::win_virtual::protect(*base + i * page, page, access::read).has_value());
    }

    auto tok = mem::win_nt_fallback::protect(*base, 5 * page, rwx);
    REQUIRE_FALSE(tok.has_value());
    REQUIRE(tok.error().code == shng::errc::failed_to_protect);
    REQUIRE(prot_at(*base) == (access::read | access::write));

    shng::os::free(*base, 5 * page);
}

TEST_CASE("protect on a free range fails", "[memory]") {
    const auto page = shng::os::info().page_size;
    auto       base = shng::os::allocate(page, access::read | access::write);
    REQUIRE(base.has_value());
    shng::os::free(*base, page);

    auto tok = mem::win_nt_fallback::protect(*base, page, rwx);
    REQUIRE_FALSE(tok.has_value());
    REQUIRE(tok.error().code == shng::errc::failed_to_protect);
}

TEMPLATE_TEST_CASE("prepare then protect and write succeed",
                   "[memory]",
                   mem::win_nt,
                   mem::win_nt_fallback,
                   mem::win_write_process_memory,
                   mem::win_nt_write) {
    TestType::prepare();

    const std::array<std::uint8_t, 1> original {0xC3};
    auto                              code = shng::test::make_code(original);
    REQUIRE(code.address() != 0);

    const std::array<std::uint8_t, 1> patch {0x90};
    REQUIRE(TestType::write(code.address(), patch).has_value());
    REQUIRE(*reinterpret_cast<const std::uint8_t *>(code.address()) == 0x90);
}

TEMPLATE_TEST_CASE("write to a non-executable page never makes it executable",
                   "[memory]",
                   mem::win_virtual,
                   mem::win_nt,
                   mem::win_nt_fallback,
                   mem::win_write_process_memory,
                   mem::win_nt_write) {
    const auto page = shng::os::info().page_size;
    auto       base = shng::os::allocate(page, access::read | access::write);
    REQUIRE(base.has_value());

    // A second thread samples the protection while the writes run, so a transient execute
    // bit inside write() shows up as well as one left behind.
    std::atomic<bool> stop {false};
    std::atomic<bool> saw_execute {false};
    std::thread       sampler([&] {
        while (!stop.load()) {
            auto r = shng::os::query(*base);
            if (r && shng::os::has(r->prot, access::execute)) {
                saw_execute.store(true);
            }
        }
    });

    bool                              all_written = true;
    const std::array<std::uint8_t, 2> patch {0x90, 0xC3};
    for (int i = 0; i < 2000; ++i) {
        all_written = TestType::write(*base, patch).has_value() && all_written;
    }
    stop.store(true);
    sampler.join();

    CHECK(all_written);
    CHECK_FALSE(saw_execute.load());
    CHECK(prot_at(*base) == (access::read | access::write));
    CHECK(*reinterpret_cast<const std::uint8_t *>(*base) == 0x90);

    shng::os::free(*base, page);
}

TEMPLATE_TEST_CASE("nt protect survives a hook that denies the pseudo-handle",
                   "[memory]",
                   mem::win_nt,
                   mem::win_nt_fallback) {
    const std::array<std::uint8_t, 1> original {0xC3};
    auto                              code = shng::test::make_code(original);
    REQUIRE(code.address() != 0);

    using policies = shng::with_threads<shng::default_policies, shng::threads::none>;
    auto *target   = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtProtectVirtualMemory");
    REQUIRE(target != nullptr);
    auto hook =
        shng::inline_hook<nt_protect_sig, policies>::create(reinterpret_cast<void *>(target),
                                                            &deny_pseudo_handle,
                                                            {.start_disabled = true});
    REQUIRE(hook.has_value());
    g_nt_protect_original = hook->original();
    g_guarded_page.store(code.address());
    REQUIRE(hook->enable().has_value());

    const std::array<std::uint8_t, 1> patch {0x90};
    const auto                        res = TestType::write(code.address(), patch);

    g_guarded_page.store(0);
    REQUIRE(hook->disable().has_value());
    REQUIRE(res.has_value());
    REQUIRE(*reinterpret_cast<const std::uint8_t *>(code.address()) == 0x90);
}
