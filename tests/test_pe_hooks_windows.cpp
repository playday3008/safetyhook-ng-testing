#include <cstddef>
#include <cstdint>
#include <cstring>

#include <expected>
#include <span>
#include <vector>

#include <windows.h>

#include <catch2/catch_test_macros.hpp>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/eat_hook.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/iat_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/observer.hpp>

namespace {
    using namespace shng;

    using pid_fn    = DWORD WINAPI();
    using export_fn = int __cdecl(int);

    constexpr const char *k_export_dll = "shng_pe_export.dll";
    constexpr const char *k_import_dll = "shng_pe_import.dll";

    auto WINAPI fake_pid() -> DWORD {
        return 4242;
    }

    auto __cdecl hooked_export(int x) -> int {
        return x * 100;
    }

    /// A fresh call through the IAT each time; inlined, the compiler may reuse a loaded import
    /// address across the hook.
    __declspec(noinline) auto call_pid() -> DWORD {
        return GetCurrentProcessId();
    }

    auto to_vector(std::span<const std::uint8_t> s) -> std::vector<std::uint8_t> {
        return {s.begin(), s.end()};
    }

#ifndef SHNG_ARCH_ARM64
    auto word_bytes(std::uint32_t w) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(sizeof(w));
        std::memcpy(out.data(), &w, sizeof(w));
        return out;
    }
#endif

    struct recording_observer {
        static inline int                       patches {};
        static inline int                       unpatches {};
        static inline patch_kind                kind {};
        static inline std::uintptr_t            address {};
        static inline std::vector<std::uint8_t> original;
        static inline std::vector<std::uint8_t> replacement;
        static inline std::vector<std::uint8_t> restored;

        static void clear() {
            patches   = 0;
            unpatches = 0;
            kind      = {};
            address   = 0;
            original.clear();
            replacement.clear();
            restored.clear();
        }

        static void on_patch(std::uintptr_t                a,
                             std::span<const std::uint8_t> before,
                             std::span<const std::uint8_t> after,
                             patch_kind                    k) {
            ++patches;
            kind        = k;
            address     = a;
            original    = to_vector(before);
            replacement = to_vector(after);
        }

        static void
            on_unpatch(std::uintptr_t a, std::span<const std::uint8_t> bytes, patch_kind k) {
            ++unpatches;
            kind     = k;
            address  = a;
            restored = to_vector(bytes);
        }
    };

    using observed = with_observer<default_policies, recording_observer>;

    struct counting_alloc {
        static inline int allocs {};
        static inline int frees {};

        static auto allocate(std::size_t size, alloc::near_range range, const options &o)
            -> std::expected<alloc::allocation, error> {
            ++allocs;
            return alloc::nearby::allocate(size, range, o);
        }

        static void free(const alloc::allocation &a) {
            ++frees;
            alloc::nearby::free(a);
        }
    };

    using counted = with_alloc<default_policies, counting_alloc>;

    /// find_export_rva can return an unaligned pointer (lld-link), so it is never dereferenced.
    auto read_rva(const std::uint32_t *entry) -> std::uint32_t {
        std::uint32_t rva = 0;
        std::memcpy(&rva, entry, sizeof(rva));
        return rva;
    }

    auto prot_at(std::uintptr_t address) -> os::access {
        auto r = os::query(address);
        REQUIRE(r.has_value());
        return r->prot;
    }

    auto load(const char *name) -> std::uintptr_t {
        HMODULE module = LoadLibraryA(name);
        REQUIRE(module != nullptr);
        return reinterpret_cast<std::uintptr_t>(module);
    }

    auto proc(std::uintptr_t module, const char *name) -> std::uintptr_t {
        return reinterpret_cast<std::uintptr_t>(
            GetProcAddress(reinterpret_cast<HMODULE>(module), name));
    }

    auto exe_base() -> std::uintptr_t {
        auto base = pe::module_base(nullptr);
        REQUIRE(base.has_value());
        return *base;
    }
} // namespace

TEST_CASE("iat hook redirects the test exe's import of kernel32!GetCurrentProcessId", "[pe][iat]") {
    const DWORD          pid  = call_pid();
    const std::uintptr_t exe  = exe_base();
    const auto           slot = pe::find_import(exe, "kernel32.dll", "GetCurrentProcessId");
    REQUIRE(slot.has_value());
    const auto slot_address = reinterpret_cast<std::uintptr_t>(*slot);
    const auto prot         = prot_at(slot_address);

    recording_observer::clear();
    auto h =
        iat_hook<pid_fn, observed>::create(exe, "KERNEL32.DLL", "GetCurrentProcessId", &fake_pid);
    REQUIRE(h.has_value());
    CHECK(h->enabled());
    CHECK(h->slot() == slot_address);
    CHECK(h->destination() == &fake_pid);
    CHECK(call_pid() == 4242);
    CHECK(h->original()() == pid);
    CHECK(prot_at(slot_address) == prot);
    CHECK(recording_observer::patches == 1);
    CHECK(recording_observer::kind == patch_kind::import_slot);
    CHECK(recording_observer::address == slot_address);

    REQUIRE(h->disable().has_value());
    CHECK(call_pid() == pid);
    REQUIRE(h->enable().has_value());
    CHECK(call_pid() == 4242);

    h->reset();
    CHECK_FALSE(static_cast<bool>(*h));
    CHECK(call_pid() == pid);
    CHECK(prot_at(slot_address) == prot);
    CHECK(recording_observer::unpatches == 2);
    CHECK(recording_observer::kind == patch_kind::import_slot);
}

TEST_CASE("iat hook on a read-only IAT page keeps its protection", "[pe][iat]") {
    const DWORD          pid  = call_pid();
    const std::uintptr_t exe  = exe_base();
    const auto           slot = pe::find_import(exe, "kernel32.dll", "GetCurrentProcessId");
    REQUIRE(slot.has_value());
    const auto slot_address = reinterpret_cast<std::uintptr_t>(*slot);

    DWORD old = 0;
    REQUIRE(VirtualProtect(static_cast<void *>(*slot), sizeof(void *), PAGE_READONLY, &old) != 0);
    CHECK(prot_at(slot_address) == os::access::read);
    {
        auto h = iat_hook<pid_fn>::create(exe, "kernel32.dll", "GetCurrentProcessId", &fake_pid);
        REQUIRE(h.has_value());
        CHECK(call_pid() == 4242);
        CHECK(prot_at(slot_address) == os::access::read);
    }
    CHECK(call_pid() == pid);
    CHECK(prot_at(slot_address) == os::access::read);
    DWORD ignored = 0;
    REQUIRE(VirtualProtect(static_cast<void *>(*slot), sizeof(void *), old, &ignored) != 0);
}

TEST_CASE("iat by ordinal", "[pe][iat]") {
    // shng_pe_import.dll imports shng_test_by_ordinal by ordinal 7 only (NONAME in the .def).
    const std::uintptr_t user = load(k_import_dll);
    auto *call = reinterpret_cast<export_fn *>(proc(user, "shng_test_call_by_ordinal"));
    REQUIRE(call != nullptr);
    CHECK(call(21) == 42);

    CHECK(pe::find_import(user, k_export_dll, "shng_test_by_ordinal").error().code ==
          errc::invalid_argument);
    CHECK(iat_hook<export_fn>::create(user, k_export_dll, 99, &hooked_export).error().code ==
          errc::invalid_argument);

    auto h = iat_hook<export_fn>::create(user, "SHNG_PE_EXPORT.DLL", 7, &hooked_export);
    REQUIRE(h.has_value());
    CHECK(call(21) == 2100);
    CHECK(h->original()(21) == 42);
    h->reset();
    CHECK(call(21) == 42);
}

#ifdef SHNG_ARCH_ARM64
TEST_CASE("eat hook fails with unsupported_instruction on ARM64 and changes nothing", "[pe][eat]") {
    const std::uintptr_t dll    = load(k_export_dll);
    const std::uintptr_t before = proc(dll, "shng_test_export");
    const auto           entry  = pe::find_export_rva(dll, "shng_test_export");
    REQUIRE(entry.has_value());
    const std::uint32_t old_rva = read_rva(*entry);
    counting_alloc::allocs      = 0;
    counting_alloc::frees       = 0;

    auto h = eat_hook<export_fn, counted>::create(dll, "shng_test_export", &hooked_export);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::unsupported_instruction);
    CHECK(read_rva(*entry) == old_rva);
    CHECK(proc(dll, "shng_test_export") == before);
    CHECK(counting_alloc::allocs == counting_alloc::frees);
}
#else
TEST_CASE("eat hook changes GetProcAddress result", "[pe][eat]") {
    const std::uintptr_t dll    = load(k_export_dll);
    const std::uintptr_t before = proc(dll, "shng_test_export");
    REQUIRE(before != 0);
    const auto entry = pe::find_export_rva(dll, "shng_test_export");
    REQUIRE(entry.has_value());
    const std::uint32_t old_rva       = read_rva(*entry);
    const auto          entry_address = reinterpret_cast<std::uintptr_t>(*entry);
    CHECK(dll + old_rva == before);
    const auto prot = prot_at(entry_address);

    recording_observer::clear();
    auto h = eat_hook<export_fn, observed>::create(dll, "shng_test_export", &hooked_export);
    REQUIRE(h.has_value());
    CHECK(h->slot() == entry_address);
    const std::uintptr_t now = proc(dll, "shng_test_export");
    CHECK(now == h->thunk());
    CHECK(now != before);
    CHECK(reinterpret_cast<export_fn *>(now)(3) == 300);
    CHECK(h->original() == reinterpret_cast<export_fn *>(before));
    CHECK(h->original()(3) == 4);
    CHECK(prot_at(entry_address) == prot);
    CHECK(recording_observer::patches == 1);
    CHECK(recording_observer::kind == patch_kind::export_slot);
    CHECK(recording_observer::address == entry_address);
    CHECK(recording_observer::original == word_bytes(old_rva));
    CHECK(recording_observer::replacement ==
          word_bytes(static_cast<std::uint32_t>(h->thunk() - dll)));

    // `stale` stands for a GetProcAddress result or an IAT slot bound while hooked.
    auto *stale = reinterpret_cast<export_fn *>(now);
    REQUIRE(h->disable().has_value());
    CHECK(proc(dll, "shng_test_export") == before);
    CHECK(stale(3) == 4);
    CHECK(h->disable().error().code == errc::not_enabled);
    REQUIRE(h->enable().has_value());
    CHECK(h->enable().error().code == errc::already_enabled);
    CHECK(proc(dll, "shng_test_export") == now);
    CHECK(stale(3) == 300);

    h->reset();
    CHECK_FALSE(static_cast<bool>(*h));
    CHECK(proc(dll, "shng_test_export") == before);
    CHECK(stale(3) == 4);
    CHECK(read_rva(*entry) == old_rva);
    CHECK(prot_at(entry_address) == prot);
    CHECK(recording_observer::unpatches == 2);
    CHECK(recording_observer::restored == word_bytes(old_rva));
}

TEST_CASE("eat thunk is freed only if it was never published", "[pe][eat]") {
    const std::uintptr_t dll    = load(k_export_dll);
    const std::uintptr_t before = proc(dll, "shng_test_export");
    counting_alloc::allocs      = 0;
    counting_alloc::frees       = 0;

    auto unpublished = eat_hook<export_fn, counted>::create(dll,
                                                            "shng_test_export",
                                                            &hooked_export,
                                                            options {.start_disabled = true});
    REQUIRE(unpublished.has_value());
    CHECK(proc(dll, "shng_test_export") == before);
    unpublished->reset();
    CHECK(counting_alloc::allocs == 1);
    CHECK(counting_alloc::frees == 1);

    auto published = eat_hook<export_fn, counted>::create(dll, "shng_test_export", &hooked_export);
    REQUIRE(published.has_value());
    auto *stale = reinterpret_cast<export_fn *>(proc(dll, "shng_test_export"));
    published->reset();
    CHECK(counting_alloc::allocs == 2);
    CHECK(counting_alloc::frees == 1);
    CHECK(stale(5) == 6);
    CHECK(proc(dll, "shng_test_export") == before);
}
#endif

TEST_CASE("forwarded export rejected", "[pe][eat]") {
    const std::uintptr_t dll    = load(k_export_dll);
    const std::uintptr_t before = proc(dll, "shng_test_forward");
    REQUIRE(before != 0);
    CHECK(before == proc(load("kernel32.dll"), "GetTickCount"));

    CHECK(pe::find_export_rva(dll, "shng_test_forward").error().code == errc::invalid_argument);
    recording_observer::clear();
    auto h = eat_hook<pid_fn, observed>::create(dll, "shng_test_forward", &fake_pid);
    REQUIRE_FALSE(h.has_value());
    CHECK(h.error().code == errc::invalid_argument);
    CHECK(recording_observer::patches == 0);
    CHECK(proc(dll, "shng_test_forward") == before);
}

TEST_CASE("missing symbol gives errc::invalid_argument and nothing patched", "[pe]") {
    const DWORD          pid    = call_pid();
    const std::uintptr_t exe    = exe_base();
    const std::uintptr_t dll    = load(k_export_dll);
    const std::uintptr_t before = proc(dll, "shng_test_export");
    recording_observer::clear();

    auto by_name =
        iat_hook<pid_fn, observed>::create(exe, "kernel32.dll", "NoSuchFunction", &fake_pid);
    CHECK(by_name.error().code == errc::invalid_argument);
    auto no_dll =
        iat_hook<pid_fn, observed>::create(exe, "no_such.dll", "GetCurrentProcessId", &fake_pid);
    CHECK(no_dll.error().code == errc::invalid_argument);
    auto by_ordinal = iat_hook<pid_fn, observed>::create(exe, "kernel32.dll", 0xFFFF, &fake_pid);
    CHECK(by_ordinal.error().code == errc::invalid_argument);
    auto eat = eat_hook<export_fn, observed>::create(dll, "no_such_export", &hooked_export);
    CHECK(eat.error().code == errc::invalid_argument);
    CHECK(pe::find_export_rva(dll, "").error().code == errc::invalid_argument);
    CHECK(pe::module_base("no_such_module.dll").error().code == errc::invalid_argument);

    CHECK(recording_observer::patches == 0);
    CHECK(call_pid() == pid);
    CHECK(proc(dll, "shng_test_export") == before);
}

TEST_CASE("malformed images give errc::invalid_argument", "[pe]") {
    const std::size_t page = os::info().page_size;
    const auto        mem  = os::allocate(2 * page, os::access::read | os::access::write);
    REQUIRE(mem.has_value());
    const std::uintptr_t base       = *mem;
    auto                 bad_import = [&]() -> bool {
        const auto r = pe::find_import(base, "kernel32.dll", "GetCurrentProcessId");
        return !r && r.error().code == errc::invalid_argument;
    };
    auto bad_export = [&]() -> bool {
        const auto r = pe::find_export_rva(base, "anything");
        return !r && r.error().code == errc::invalid_argument;
    };

    CHECK(bad_import());
    CHECK(bad_export());
    CHECK(pe::find_import(0, "kernel32.dll", "GetCurrentProcessId").error().code ==
          errc::invalid_argument);

    auto *dos     = reinterpret_cast<IMAGE_DOS_HEADER *>(base);
    dos->e_magic  = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = static_cast<LONG>(2 * page);
    CHECK(bad_import()); // NT headers past the readable mapping.

    dos->e_lfanew = 0x80;
    auto *nt      = reinterpret_cast<IMAGE_NT_HEADERS *>(base + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
#ifdef SHNG_ARCH_X64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
#elifdef SHNG_ARCH_X86
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
#elifdef SHNG_ARCH_ARM64
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_ARM64;
#endif
    auto &opt               = nt->OptionalHeader;
    opt.Magic               = IMAGE_NT_OPTIONAL_HDR_MAGIC;
    opt.SizeOfImage         = static_cast<DWORD>(2 * page);
    opt.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    auto &imports           = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    auto &exports           = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    CHECK(bad_import()); // No import directory.
    CHECK(bad_export());

    // Directories running past SizeOfImage.
    imports = {.VirtualAddress = static_cast<DWORD>((2 * page) - 8), .Size = 0x100};
    exports = imports;
    CHECK(bad_import());
    CHECK(bad_export());

    // Inside a SizeOfImage that claims far more than is mapped.
    opt.SizeOfImage = 0x10'0000;
    imports         = {.VirtualAddress = 0x8'0000, .Size = 0x100};
    exports         = imports;
    CHECK(bad_import());
    CHECK(bad_export());

    // A descriptor whose name, and an export directory whose name table, point out of the image.
    opt.SizeOfImage          = static_cast<DWORD>(2 * page);
    imports                  = {.VirtualAddress = static_cast<DWORD>(page), .Size = 0x40};
    auto *desc               = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR *>(base + page);
    desc->Name               = 0xFFFF'FF00U;
    desc->FirstThunk         = 0x10;
    desc->OriginalFirstThunk = 0x10;
    CHECK(bad_import());
    exports             = {.VirtualAddress = static_cast<DWORD>(page + 0x100), .Size = 0x40};
    auto *dir           = reinterpret_cast<IMAGE_EXPORT_DIRECTORY *>(base + page + 0x100);
    dir->NumberOfNames  = 1;
    dir->AddressOfNames = 0xFFFF'FF00U;
    CHECK(bad_export());

    os::free(base, 2 * page);
}
