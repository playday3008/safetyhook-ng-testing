# safetyhook-ng Step 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship safetyhook-ng with inline, mid and VMT hooks for x86 and x64 on Windows and Linux, with every policy axis pluggable, built as a static library, a shared library and a C++ module, and proven by migrating PatchFix onto it.

**Architecture:**
- **Public hook classes** are templates over a static policy pack: `inline_hook<Sig, Policies>`, `mid_hook<Policies>`, `vmt_hook<Policies>`.
- **Policies** are non-template structs with static functions, defined in the library. They cover memory, threads, allocation, patch form and observer.
- **The non-template engine** (decode, relocate, plan, block heap) owns all global state and is the only exported surface in shared builds.
- **Capstone 6** sits behind an internal decoder interface.
- **Mid-hook stubs** are pre-assembled byte templates.

**Tech Stack:** C++23, CMake 3.28+ with Ninja Multi-Config, Capstone 6.0.0-Alpha11, Catch2 v3.15.1, clang-cl via msvc-wine, GCC 16, Clang 22, MSVC (CI).

**Spec:** `docs/superpowers/specs/2026-11-28-safetyhook-ng-design.md`

## Global Constraints

- The project and CMake target are `safetyhook-ng`, with alias `safetyhook-ng::safetyhook-ng`. Headers live under `include/safetyhook-ng/`, the namespace is `shng`, and the macro prefix is `SHNG_`.
- C++23, `CMAKE_CXX_EXTENSIONS OFF`. The library builds with `-fno-exceptions -fno-rtti` (MSVC: `/EHs-c- /GR-` plus `_HAS_EXCEPTIONS=0`) on every configuration.
- No global constructors in library code. Every namespace-scope object is `constinit` or `constexpr`.
- No `std::vector`, `std::shared_ptr`, `std::function` or `std::mutex` in public signatures or exported layouts. `std::expected`, `std::span` and `std::string_view` are allowed.
- All library heap use goes through `shng::heap` (Task 2).
- Between a thread freeze and its thaw, the code must not allocate from the heap or take any lock other than the library's own.
- MIT license, copyright `PlayDay`. No code copied from cursey/safetyhook.
- Follow PatchFix style:
  - `.clang-format` and `.clang-tidy` from `../AC.Rogue.PatchFix`, with the include categories adapted.
  - `#pragma once`.
  - Trailing return types.
  - Right-aligned pointers.
  - Doxygen `///` comments on public API only.
- Conventional Commits. No attribution trailers. ASCII-only in code, comments and commit messages.
- Capstone is pinned to tag `6.0.0-Alpha11`, commit `6fb96b12925a33ddc36805702a524a890d2ba09b`. Catch2 is pinned to `v3.15.1`.
- The default thread policy is `threads::win_trap` on Windows and `threads::linux_signal_stop` on Linux.
- Every write to code is followed by an instruction-cache flush.
- Every trampoline or stub allocation tracks a write address and an execute address separately (equal in RWX mode).

## Review Focus

1. **Hook target on the same page as code the installing thread is running.** With `win_trap`, this happens when the library or the caller sits next to the target. The install must still succeed rather than self-fault and hang. Test: `trap policy survives target on installer page` (Task 11).
2. **Frozen threads that hold the malloc or heap lock.** Installing a hook while other threads spin in `malloc`/`free` must not deadlock under any thread policy. Tests: `suspend_all no deadlock with heap-hammering threads` (Task 11) and `signal_stop no deadlock with malloc-hammering threads` (Task 12).
3. **Linux threads that block the stop signal.** `signal_stop` must return `errc::thread_freeze_failed` within the timeout, release every parked thread, and leave the target unpatched. It must never hang. Test: `signal_stop fails cleanly when a thread blocks the signal` (Task 12).
4. **Two threads installing hooks at once.** Both must succeed with no interleaved freezes, and both hooks must work. Tests: `concurrent installs from two threads` (Tasks 11 and 12).
5. **Stolen bytes that contain a branch back into the stolen range, or a function that ends before the patch size.** The relocator must retarget the internal branch or return `errc::not_enough_space`. It must never emit a jump into overwritten bytes. Tests: `internal branch into stolen range is retargeted` and `function shorter than patch fails` (Task 9).

## Prerequisites (user action)

- The `linux-x86` preset needs 32-bit C++ libraries. `glibc-devel.i686` is already installed. Install the rest with `sudo dnf install libstdc++-devel.i686 libatomic.i686`.
- msvc-wine must be in `~/.msvc` (it already is).

## Execution notes (agent teams)

- **Tasks 1-3, 7-10 and 13-15 are sequential.** The lead runs them.
- **Tasks 4 and 5 are parallel.** Teammate `win` owns `src/os/windows/` and `src/policy/windows/`. Teammate `linux` owns `src/os/linux/`, `src/os/posix/` and `src/policy/linux/`. Both start only after Task 3 has committed the interface headers.
- **Tasks 11 and 12 are parallel**, with the same split.
- **Task 17's shared-library and module halves are parallel**, one teammate each.
- A separate reviewer (teammate or subagent) gates each task. The implementer never reviews its own task.

## File Structure

```
.clang-format .clang-tidy .clangd .editorconfig .gitattributes .gitignore LICENSE
CMakeLists.txt CMakePresets.json
cmake/deps/capstone.cmake cmake/deps/catch2.cmake
cmake/toolchains/msvc-wine-clang-cl.cmake  -x64.cmake  -x86.cmake   (copied from PatchFix)
cmake/toolchains/linux-x86.cmake
.github/workflows/build.yml
include/safetyhook-ng.hpp                         umbrella
include/safetyhook-ng/config.hpp                  SHNG_ARCH_*, SHNG_OS_*, SHNG_API
include/safetyhook-ng/error.hpp                   errc, error, to_string
include/safetyhook-ng/heap.hpp                    heap hook
include/safetyhook-ng/os.hpp                      region queries, raw allocation, icache flush
include/safetyhook-ng/options.hpp                 options, arena fwd
include/safetyhook-ng/policy/memory.hpp           memory_policy concept, restore_token, built-ins
include/safetyhook-ng/policy/threads.hpp          thread_policy concept, ip_map, built-ins
include/safetyhook-ng/policy/alloc.hpp            alloc_policy concept, allocation, near_range, built-ins, pool, arena
include/safetyhook-ng/policy/patch.hpp            jump_form, patch_policy concept, built-ins
include/safetyhook-ng/policy/observer.hpp         patch_kind, observer_policy concept, observer::none
include/safetyhook-ng/policy/default_policies.hpp default pack + rebinding helpers
include/safetyhook-ng/detail/engine.hpp           exported engine entry points used by hook templates
include/safetyhook-ng/detail/function_ref.hpp     non-owning callable ref
include/safetyhook-ng/inline_hook.hpp
include/safetyhook-ng/batch.hpp
include/safetyhook-ng/context.hpp                 selects arch context
include/safetyhook-ng/arch/x86/context.hpp        Xmm, context32, context64
include/safetyhook-ng/mid_hook.hpp
include/safetyhook-ng/vmt_hook.hpp
include/safetyhook-ng/easy.hpp
src/engine/{error.cpp,heap.cpp,block_heap.hpp,block_heap.cpp,alloc.cpp,inline_engine.cpp,mid_engine.cpp,vmt_engine.cpp,freeze_lock.cpp}
src/decode/{decoder.hpp,capstone.cpp}
src/arch/x86/{relocate.hpp,relocate.cpp,jumps.hpp,jumps.cpp}
src/arch/x86/stubs/{mid_win64.S,mid_win32.S,mid_sysv64.S,mid_sysv32.S,mid_stubs.inc}
src/os/windows/os.cpp   src/os/linux/os.cpp   src/os/posix/maps.{hpp,cpp}
src/policy/windows/{memory.cpp,trap.cpp,suspend_all.cpp}
src/policy/linux/{memory.cpp,signal_stop.cpp}
module/safetyhook-ng.cppm
tools/gen_stubs.py
tests/CMakeLists.txt tests/support/{code_buffer.hpp,code_buffer.cpp,counting_heap.hpp}
tests/test_*.cpp   tests/consumer/{noexcept_consumer.cpp,shared_consumer.cpp,module_consumer.cpp}
```

---

### Task 1: Scaffolding, tooling, CI skeleton

**Files:**
- Create: everything under "File Structure" at the top level, plus `cmake/`, `.github/workflows/build.yml`, `include/safetyhook-ng/config.hpp`, `src/engine/error.cpp` (placeholder TU so the library target exists), `tests/CMakeLists.txt`, `tests/test_config.cpp`.

**Interfaces:**
- Produces:
  - `config.hpp` defines exactly one of `SHNG_ARCH_X86`, `SHNG_ARCH_X64`, `SHNG_ARCH_ARM64`, `SHNG_ARCH_ARM32`, `SHNG_ARCH_RV64`. The choice is keyed on compiler macros only, like PatchFix `core/arch.hpp`: `_M_X64 || __x86_64__`, `_M_IX86 || __i386__`, `_M_ARM64 || __aarch64__`, `__arm__`, `__riscv && __riscv_xlen == 64`.
  - It also defines exactly one of `SHNG_OS_WINDOWS` (`_WIN32`), `SHNG_OS_LINUX` (`__linux__`) and `SHNG_OS_FREEBSD` (`__FreeBSD__`).
  - `SHNG_API`:
    - Empty unless `SHNG_SHARED` is defined.
    - When shared: on `_WIN32`, `__declspec(dllexport)` if `SHNG_BUILDING` is defined, otherwise `__declspec(dllimport)`.
    - When shared on other OSes: `__attribute__((visibility("default")))`.
    - The choice is keyed on the target platform, not the compiler.
  - Every unsupported architecture/OS combination in step 1 gives `#error`. Step 1 supports X86/X64 on Windows and Linux.
  - CMake options:
    - `SHNG_BUILD_TESTS` (OFF by default).
    - `SHNG_WERROR` (OFF).
    - `SHNG_SHARED` (OFF), which selects the library type.
    - `SHNG_BUILD_MODULE` (OFF).
    - `SHNG_SYSTEM_CAPSTONE` (OFF). When ON, use `find_package(capstone CONFIG REQUIRED)`.
  - Library target: `safetyhook-ng` with alias `safetyhook-ng::safetyhook-ng`. Test target: `safetyhook-ng.tests`.

- [ ] **Step 1:** `git checkout -b feat/step1` from `main`.
- [ ] **Step 2:** Copy `.clang-format`, `.clang-tidy`, `.clangd`, `.editorconfig`, `.gitattributes` and `.gitignore` from `../AC.Rogue.PatchFix`. In `.clang-format` IncludeCategories:
  - External libraries become `^<(capstone|catch2)/` at priority 40, with Catch2 keeping 35.
  - `"core/logger.hpp"` and `"games/"` are replaced by `^<safetyhook-ng/` (priority 50) and `^"` (priority 80).
  - Windows system headers add `winternl|tlhelp32`.

  In `.clangd`, delete the per-game `PathMatch` blocks.
- [ ] **Step 3:** Write `LICENSE` (MIT, `Copyright (c) 2026 PlayDay`).
- [ ] **Step 4:** Write `cmake/deps/catch2.cmake`. Copy it from PatchFix, using the target name `Catch2`.
- [ ] **Step 5:** Write `cmake/deps/capstone.cmake`:
  - FetchContent at commit `6fb96b12925a33ddc36805702a524a890d2ba09b`, `EXCLUDE_FROM_ALL`.
  - Cache-FORCE these options:
    - `CAPSTONE_ARCHITECTURE_DEFAULT OFF`
    - `CAPSTONE_X86_SUPPORT ON` (when `CMAKE_SYSTEM_PROCESSOR` is x86/x64)
    - `CAPSTONE_BUILD_STATIC_LIBS ON`
    - `CAPSTONE_BUILD_SHARED_LIBS OFF`
    - `CAPSTONE_BUILD_DIET OFF`
    - `CAPSTONE_BUILD_CSTOOL OFF`
    - `CAPSTONE_BUILD_LEGACY_TESTS OFF`
    - `CAPSTONE_BUILD_CSTEST OFF`
    - `CAPSTONE_INSTALL OFF`
    - `CAPSTONE_USE_DEFAULT_ALLOC ON`
  - Set `capstone_static` to `POSITION_INDEPENDENT_CODE ON` and `C_VISIBILITY_PRESET hidden`, with its include directories promoted to SYSTEM (same trick as PatchFix's safetyhook.cmake).
  - Expose the result as `shng::capstone`.
- [ ] **Step 6:** Copy the three msvc-wine toolchains. Write `cmake/toolchains/linux-x86.cmake`, which sets `CMAKE_SYSTEM_PROCESSOR i686` and adds `-m32` to C, CXX and linker flags.
- [ ] **Step 7:** Write `CMakeLists.txt`:
  - `project(safetyhook-ng VERSION 0.1.0 LANGUAGES C CXX ASM)`.
  - Shared warning options as in PatchFix (`/W4` or `-Wall -Wextra -Wpedantic`, with werror behind `SHNG_WERROR`).
  - The library target with `cxx_std_23` and PRIVATE no-exceptions/no-RTTI flags.
  - `CXX_VISIBILITY_PRESET hidden` and `VISIBILITY_INLINES_HIDDEN ON`.
  - `SHNG_BUILDING` as a PRIVATE definition; `SHNG_SHARED` as PUBLIC when shared.
  - Link Capstone PRIVATE.
  - On Windows, link `ntdll` PRIVATE.
  - Include `tests/` when `SHNG_BUILD_TESTS` is set.
- [ ] **Step 8:** Write `CMakePresets.json`, mirroring PatchFix's structure:
  - Configure presets:
    - `linux-x64-gcc`, `linux-x64-clang`, `linux-x86-gcc` (all Ninja Multi-Config, `build/<name>`).
    - `wine-x64`, `wine-x86` (PatchFix toolchains, `build/wine-x64`, `build/wine-x86`).
    - `windows-x64`, `windows-x86` (VS 18 2026, ClangCL).
    - `windows-x64-msvc` (VS 18 2026, default toolset).
  - All presets set `SHNG_BUILD_TESTS=ON` and `SHNG_WERROR=ON`.
  - Each configure preset gets `-release` and `-debug` build presets and a matching test preset.
- [ ] **Step 9: Write the failing test** `tests/test_config.cpp`:

```cpp
TEST_CASE("exactly one architecture macro matches the pointer size") {
#if defined(SHNG_ARCH_X64)
    STATIC_REQUIRE(sizeof(void *) == 8);
#elif defined(SHNG_ARCH_X86)
    STATIC_REQUIRE(sizeof(void *) == 4);
#endif
    STATIC_REQUIRE((0
#ifdef SHNG_ARCH_X86
                    + 1
#endif
#ifdef SHNG_ARCH_X64
                    + 1
#endif
                    ) == 1);
}
```

- [ ] **Step 10:** Run `cmake --preset linux-x64-clang && cmake --build --preset linux-x64-clang-debug`. Expected: FAIL, because `safetyhook-ng/config.hpp` does not exist.
- [ ] **Step 11:** Write `include/safetyhook-ng/config.hpp` per Interfaces.
- [ ] **Step 12:** Run `ctest --preset linux-x64-clang-debug`. Expected: `100% tests passed`. Then run `cmake --preset wine-x64 && cmake --build --preset wine-x64-debug && ctest --preset wine-x64-debug`. Expected: PASS under wine.
- [ ] **Step 13:** Write `.github/workflows/build.yml` with these jobs:
  - `format`: `clang-format --dry-run --Werror` over `include src tests module`.
  - `tidy`: linux-x64-clang Debug, with the compile DB filtered to Debug as in PatchFix, and `--warnings-as-errors='*'` over `src`.
  - `linux`: a matrix of the three linux presets. Install the `g++-multilib` packages for x86. Build and ctest Release and Debug.
  - `windows`: a matrix of `windows-x64`, `windows-x86` and `windows-x64-msvc` on `windows-2025-vs2026`. Build and ctest.
  - `stubs`: added in Task 13.

  Pin the action versions PatchFix uses (`actions/checkout@v7`, `actions/cache@v6`).
- [ ] **Step 14:** Commit `chore: scaffold safetyhook-ng build, tooling and CI`.

### Task 2: Errors and heap hook

**Files:**
- Create: `include/safetyhook-ng/error.hpp`, `include/safetyhook-ng/heap.hpp`, `src/engine/error.cpp`, `src/engine/heap.cpp`, `tests/support/counting_heap.hpp`, `tests/test_error.cpp`, `tests/test_heap.cpp`

**Interfaces:**
- Produces:

```cpp
namespace shng {
    enum class errc : std::uint8_t {
        bad_allocation, no_memory_in_range, failed_to_query, failed_to_protect, failed_to_write,
        failed_to_decode, unsupported_instruction, ip_relative_out_of_range, not_enough_space,
        thread_freeze_failed, invalid_argument, not_enabled, already_enabled,
    };
    enum class jump_form : std::uint8_t;          // defined in policy/patch.hpp; fwd-declared here
    struct attempt { jump_form form; errc code; std::uintptr_t address; };
    struct error {
        errc          code{};
        std::uintptr_t address{};      // instruction or region the failure is about, 0 if none
        std::uint32_t os_code{};       // GetLastError / NTSTATUS / errno, 0 if none
        std::array<attempt, 4> attempts{};
        std::uint8_t  attempt_count{};
    };
    SHNG_API auto to_string(errc code) -> std::string_view;
    [[nodiscard]] auto make_error(errc code, std::uintptr_t address = 0, std::uint32_t os_code = 0) -> std::unexpected<error>;

    struct heap {
        void *(*allocate)(std::size_t size, std::size_t alignment) noexcept;
        void (*deallocate)(void *ptr, std::size_t size, std::size_t alignment) noexcept;
    };
    /// Must be called before the first hook is created; returns errc::invalid_argument afterwards.
    SHNG_API auto set_heap(const heap &h) -> std::expected<void, error>;
    SHNG_API auto current_heap() -> const heap &;
}
```

Store `jump_form` as a fixed `std::uint8_t` enum, so `error.hpp` can declare it without including `patch.hpp`. `set_heap` also points Capstone's `CS_OPT_MEM` at adapters over `h`, and does so only when it is called. The "before first hook" check is a `constinit std::atomic<bool>` that the decoder sets on first `open`, plus a `shng::detail::mark_heap_in_use()` hook it calls.

- [ ] **Step 1: Write failing tests**
  - `every errc has a distinct non-empty string`: loop over `0..to_underlying(errc::already_enabled)`; every `to_string` is non-empty and all are unique.
  - `default heap returns aligned memory`: `current_heap().allocate(24, 64)` is non-null and a multiple of 64. Free it again.
  - `set_heap routes allocations`: install a `counting_heap`, allocate and free through `current_heap()`, then expect counts of 1 and 1. Mark this test `[.isolated]` and run it in its own ctest entry (`--test-spec "[isolated]"`), because `set_heap` is once-only.
- [ ] **Step 2:** Build and run. Expected: FAIL to compile.
- [ ] **Step 3:** Implement. The default heap uses `_aligned_malloc`/`_aligned_free` on Windows and `aligned_alloc` (with the size rounded up to the alignment)/`free` elsewhere. `constinit std::atomic<const heap *>`.
- [ ] **Step 4:** Run `ctest --preset linux-x64-clang-debug` and `ctest --preset wine-x64-debug`. Expected: PASS.
- [ ] **Step 5:** Commit `feat: add error model and replaceable heap`.

### Task 3: OS layer and policy interface headers

**Files:**
- Create: `include/safetyhook-ng/os.hpp`, `include/safetyhook-ng/options.hpp`, `include/safetyhook-ng/policy/{memory,threads,alloc,patch,observer}.hpp`, `include/safetyhook-ng/detail/function_ref.hpp`, `tests/test_os.cpp`, `tests/support/code_buffer.{hpp,cpp}`
- No `.cpp` implementations except declarations. Tasks 4 and 5 implement them.

**Interfaces:**
- Produces (exact):

```cpp
namespace shng::os {
    enum class access : std::uint8_t { none = 0, read = 1, write = 2, execute = 4 };
    // constexpr |, &, ~ and has(access set, access bit) -> bool
    struct region { std::uintptr_t base; std::size_t size; access prot; bool free; };
    struct system_info { std::size_t page_size; std::size_t allocation_granularity;
                         std::uintptr_t min_address; std::uintptr_t max_address; };
    SHNG_API auto info() -> const system_info &;
    SHNG_API auto query(std::uintptr_t address) -> std::expected<region, error>;
    SHNG_API auto allocate(std::size_t size, access prot) -> std::expected<std::uintptr_t, error>;
    /// Exact placement: fails with errc::no_memory_in_range unless the mapping lands at `address`.
    SHNG_API auto allocate_at(std::uintptr_t address, std::size_t size, access prot) -> std::expected<std::uintptr_t, error>;
    SHNG_API void free(std::uintptr_t address, std::size_t size);
    SHNG_API void flush_icache(std::uintptr_t address, std::size_t size);
}
namespace shng::detail {
    template<class Sig> class function_ref;   // R(Args...) only; stores void* + thunk; trivially copyable
}
namespace shng {
    class arena;                               // defined in policy/alloc.hpp
    struct options {
        bool          start_disabled = false;
        std::uint32_t freeze_timeout_ms = 1000;   // thread policies
        arena        *user_arena = nullptr;       // alloc::user
    };
}
```

  The policy concepts:

```cpp
namespace shng::memory {
    struct restore_token { struct entry { std::uintptr_t base; std::size_t size; std::uint32_t native; };
                           std::array<entry, 4> entries{}; std::uint8_t count{}; };
    template<class P> concept memory_policy = requires(std::uintptr_t a, std::size_t n, os::access p,
                                                       const restore_token &t, std::span<const std::uint8_t> b) {
        { P::protect(a, n, p) } -> std::same_as<std::expected<restore_token, error>>;
        { P::restore(t) } -> std::same_as<void>;
        { P::write(a, b) } -> std::same_as<std::expected<void, error>>;   // protects, copies, restores, flushes icache
    };
}
namespace shng::memory::detail { struct archetype; }   // declared-only memory_policy, used to state concepts
namespace shng::threads {
    struct ip_map { std::uintptr_t from; std::uintptr_t to; };   // instruction-start remaps
    template<class T> concept thread_policy = requires(std::span<const ip_map> maps,
                                                      detail::function_ref<std::expected<void, error>()> fn,
                                                      const options &o) {
        { T::template run_frozen<memory::detail::archetype>(maps, fn, o) } -> std::same_as<std::expected<void, error>>;
    };
}
```

  Every thread policy declares `template<memory::memory_policy M> static auto run_frozen(std::span<const ip_map> maps, detail::function_ref<std::expected<void, error>()> fn, const options &o) -> std::expected<void, error>;`.

```cpp
namespace shng::alloc {
    struct near_range { std::uintptr_t lo; std::uintptr_t hi; };       // allocation must lie fully in [lo, hi)
    inline constexpr near_range anywhere{0, ~std::uintptr_t{0}};
    struct allocation { std::uintptr_t exec; std::uintptr_t write; std::size_t size; };
    template<class A> concept alloc_policy = requires(std::size_t n, near_range r, const options &o, const allocation &a) {
        { A::allocate(n, r, o) } -> std::same_as<std::expected<allocation, error>>;
        { A::free(a) } -> std::same_as<void>;
    };
}
namespace shng {
    enum class jump_form : std::uint8_t { rel32, abs_indirect, hot_patch };
    namespace patch { template<class P> concept patch_policy = requires {
        { P::forms } -> std::convertible_to<std::span<const jump_form>>; }; }
    enum class patch_kind : std::uint8_t { inline_hook, mid_hook, vmt_slot };
    namespace observer { template<class O> concept observer_policy = requires(std::uintptr_t a,
                         std::span<const std::uint8_t> b, patch_kind k) {
        { O::on_patch(a, b, b, k) } -> std::same_as<void>;
        { O::on_unpatch(a, b, k) } -> std::same_as<void>; }; }
}
```

  `tests/support/code_buffer`: `auto make_code(std::span<const std::uint8_t> bytes) -> code_buffer`. It returns an RWX `os::allocate`d copy and exposes `address() -> std::uintptr_t` and `as<Fn>() -> Fn*`. It frees on destruction.

- [ ] **Step 1: Write failing tests** `tests/test_os.cpp`:
  - `info reports sane page size`: `page_size` is 4096 or larger and a power of two; `max_address > min_address`.
  - `query on code reports executable`: `query(reinterpret_cast<uintptr_t>(&some_noinline_fn))` gives `has(prot, execute)`, `!free`, and the address lies inside `[base, base+size)`.
  - `query on stack reports read-write`.
  - `allocate then query`: an `allocate(page, read|write)` region has exactly that protection.
  - `allocate_at lands exactly or fails`: find a free region with `query` and request its page-aligned base. The result is either equal to the request or `errc::no_memory_in_range`, never a different address.
  - `free gap is reported free`: after `free`, `query` of that address gives `free == true`.
- [ ] **Step 2:** Build. Expected: FAIL at link (no definitions yet). Commit the headers and tests only: `feat: declare os layer and policy interfaces`.

### Task 4: Windows OS layer and memory policies (teammate `win`)

**Files:**
- Create: `src/os/windows/os.cpp`, `src/policy/windows/memory.cpp`, `tests/test_memory_policy.cpp` (shared with Task 5, with `#ifdef` sections)
- Modify: `include/safetyhook-ng/policy/memory.hpp`, adding the declarations below

**Interfaces:**
- Consumes: Task 3 headers.
- Produces:
  - `shng::memory::win_virtual`: VirtualProtect plus memcpy.
  - `shng::memory::win_nt`: NtProtectVirtualMemory, resolved once from the `ntdll.dll` export with a constinit atomic pointer, plus memcpy.
  - `shng::memory::win_nt_fallback`: nt first, then virtual; the platform default.
  - `shng::memory::win_write_process_memory`: protect via `win_nt_fallback`; write via `WriteProcessMemory(GetCurrentProcess(), ...)`.
  - `shng::memory::win_nt_write`: protect via `win_nt_fallback`; write via `NtWriteVirtualMemory`.
  - Each built-in is a struct with `SHNG_API static` members that satisfies `memory_policy`.
  - `os::query`: `VirtualQuery`; `free` is true when `State == MEM_FREE`.
  - `os::allocate_at`: `VirtualAlloc(MEM_RESERVE|MEM_COMMIT)` at an address aligned to `allocation_granularity`.
  - `os::flush_icache`: `FlushInstructionCache(GetCurrentProcess(), ...)`.
  - Map `access` to `PAGE_*` and back. `PAGE_GUARD` and `PAGE_NOACCESS` count as no access.

- [ ] **Step 1: Write failing tests** (`#ifdef SHNG_OS_WINDOWS`). Define `TEMPLATE_TEST_CASE("memory policy writes RX code and restores protection", "", win_virtual, win_nt, win_nt_fallback, win_write_process_memory, win_nt_write)`:
  - Create a `code_buffer` with `C3`. Use `protect` to make it RX.
  - `P::write(addr, {0x90, 0xC3})` succeeds.
  - The bytes now read `90 C3`.
  - `os::query(addr).prot` equals `read|execute`.
- [ ] **Step 2:** Add `protect spanning two regions restores both`: two adjacent pages with different protections, `protect(base, 2*page, rwx)`. Expect `token.count == 2`, and after `restore` each page has its original protection.
- [ ] **Step 3:** Run `ctest --preset wine-x64-debug -R memory`. Expected: FAIL (link).
- [ ] **Step 4:** Implement `os.cpp` and `memory.cpp`. `protect` walks the range region by region with `VirtualQuery` and records each old native protection in the token. If the range spans more than 4 regions, return `errc::failed_to_protect`.
- [ ] **Step 5:** Run `ctest --preset wine-x64-debug` and `ctest --preset wine-x86-debug`. Expected: PASS, including Task 3's `test_os`.
- [ ] **Step 6:** Commit `feat(windows): add os layer and memory policies`.

### Task 5: Linux OS layer and memory policies (teammate `linux`)

**Files:**
- Create: `src/os/posix/maps.{hpp,cpp}`, `src/os/linux/os.cpp`, `src/policy/linux/memory.cpp`, and the Linux sections of `tests/test_memory_policy.cpp`
- Modify: `include/safetyhook-ng/policy/memory.hpp`, adding the declarations below

**Interfaces:**
- Consumes: Task 3 headers.
- Produces:
  - `shng::memory::posix_mprotect`: `mprotect` from libc plus memcpy; the platform default.
  - `shng::memory::linux_raw_syscall`: `mprotect` through an inline `syscall` instruction (x64: `syscall`; x86: `int 0x80`), without libc's `syscall()`, so it bypasses interposers.
  - `shng::memory::linux_proc_self_mem`: protect via `posix_mprotect`; write via `pwrite` on `/proc/self/mem`, which ignores page protection. The fd is opened once and cached in a constinit atomic.
  - `detail::maps::find(std::uintptr_t addr) -> std::expected<os::region, error>`:
    - Parses `/proc/self/maps` with `open`/`read` into a 4 KiB stack buffer, streaming line by line with no heap.
    - Gaps between mappings are returned as `free` regions.
  - `os::allocate_at`: `mmap` with `MAP_FIXED_NOREPLACE`. If the kernel ignores the flag (older than 4.17) and returns another address, `munmap` that mapping and fail with `errc::no_memory_in_range`.
  - `os::info`:
    - x64: `max_address = (1 << 47) - page_size`. The kernel never returns higher addresses without a hint, and the library never passes one.
    - x86: `0xFFFFF000`.
  - `os::flush_icache`: `__builtin___clear_cache`.
  - `restore` restores each region's exact old protection, including `PROT_NONE` regions, as `PROT_NONE` (upstream bug: os.linux.cpp:191-195).

- [ ] **Step 1: Write failing tests** (`#ifdef SHNG_OS_LINUX`):
  - A `TEMPLATE_TEST_CASE` like Task 4's, over `posix_mprotect`, `linux_raw_syscall` and `linux_proc_self_mem`.
  - `proc_self_mem writes without changing protection`: on an RX buffer, `linux_proc_self_mem::write` succeeds, and `query` reports RX throughout (check with a `maps::find` call made before and after).
  - `restore keeps PROT_NONE`: allocate a page with `none`, run `protect(rwx)` then `restore`, and expect `none`.
  - `maps parser handles more than 4 KiB of maps`: create 300 small mappings, then `query` the last one and expect it found.
- [ ] **Step 2:** Run `ctest --preset linux-x64-gcc-debug -R "memory|os"`. Expected: FAIL (link).
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run ctest for `linux-x64-gcc`, `linux-x64-clang` and `linux-x86-gcc`, Debug. Expected: PASS.
- [ ] **Step 5:** Commit `feat(linux): add os layer and memory policies`.

### Task 6: Block heap and allocation policies

**Files:**
- Create: `src/engine/block_heap.{hpp,cpp}`, `src/engine/alloc.cpp`, `tests/test_alloc.cpp`
- Modify: `include/safetyhook-ng/policy/alloc.hpp`

**Interfaces:**
- Consumes: `os::*` (Tasks 4 and 5), `heap` (Task 2).
- Produces:

```cpp
namespace shng::alloc {
    struct near   { SHNG_API static auto allocate(std::size_t, near_range, const options &) -> std::expected<allocation, error>;
                    SHNG_API static void free(const allocation &); };
    struct pool   { /* same signatures; only uses pinned chunks */ };
    struct user   { /* same signatures; uses options::user_arena, errc::invalid_argument if null */ };
    /// Pins chunks totalling at least `bytes` inside `range` for alloc::pool (and near) to use.
    SHNG_API auto reserve_pool(near_range range, std::size_t bytes) -> std::expected<void, error>;
    /// Range of addresses within +/-reach of both lo and hi (saturating), for reserve_pool around a module.
    SHNG_API auto range_around(std::uintptr_t lo, std::uintptr_t hi, std::uintptr_t reach) -> near_range;
}
namespace shng {
    class arena {   // caller-provided memory; non-copyable
      public:
        SHNG_API arena(std::uintptr_t exec_base, std::uintptr_t write_base, std::size_t size);
    };
}
```

  Block heap (internal):
  - Chunks of 64 KiB.
  - The chunk header lives in the chunk: magic, next pointer, pinned flag, and a granule bitmap of 16-byte granules.
  - Allocations are 16-byte aligned (upstream bug: 2-byte alignment).
  - A global `constinit` spinlock (`std::atomic_flag`).
  - `free` never touches the heap (upstream bug: the free path allocates).
  - An empty, unpinned chunk is released to the OS.
  - New chunks come from a search outward from the midpoint of `range` over `os::query` regions, with `os::allocate_at` at addresses aligned to `allocation_granularity` and limited to `[max(range.lo, info.min_address), min(range.hi, info.max_address))`.
  - The `arena` reuses the same bitmap logic over the caller's region, with metadata kept in the `arena` object, not in the user memory.

- [ ] **Step 1: Write failing tests:**
  - `near allocation lies within range`:
    - For x64: the range is `range_around(addr_of_fn, addr_of_fn, 1u << 31)`.
    - `allocate(200, range)` gives `exec` in range, `exec + 200 <= range.hi` and `exec % 16 == 0`.
    - For x86: `anywhere`.
  - `free does not use the heap`: install `counting_heap` (this case lives in the `[isolated]` binary from Task 2), then allocate and free 100 times. Expect `allocate_count == 0` during the frees.
  - `freed space is reused`: allocate A, free A, allocate the same size. Expect the same `exec`.
  - `empty chunk is released`: allocate in a fresh range, free, then `os::query(chunk_base).free == true`.
  - `pool only uses pinned chunks`: `pool::allocate` before any `reserve_pool` gives `errc::no_memory_in_range`. After `reserve_pool(range, 64 * 1024)` it succeeds within range, and after free the chunk stays mapped.
  - `impossible range fails`: `near_range{p, p + 16}` where `p` is mapped gives `errc::no_memory_in_range`.
  - `user arena allocates from caller memory`: on a 4 KiB RWX buffer, `user::allocate` results lie inside the buffer, and with `user_arena == nullptr` it fails with `errc::invalid_argument`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run ctest on `linux-x64-clang`, `linux-x86-gcc`, `wine-x64` and `wine-x86`. Expected: PASS.
- [ ] **Step 5:** Commit `feat: add block heap and near/pool/user allocation policies`.

### Task 7: Decoder interface and Capstone backend

**Files:**
- Create: `src/decode/decoder.hpp`, `src/decode/capstone.cpp`, `tests/test_decode.cpp`. Tests include `src/` privately via the test target's include path.

**Interfaces:**
- Produces:

```cpp
namespace shng::detail::decode {
    enum class isa : std::uint8_t { x86_32, x86_64 };
    enum class kind : std::uint8_t { plain, rel_jump, rel_call, cond_jump, loop_like, pc_rel_mem, ret, indirect_branch };
    struct insn {
        std::uintptr_t address; std::uint8_t length; kind kind;
        std::uintptr_t target;                 // branch target or pc-relative effective address, else 0
        std::uint8_t disp_offset, disp_size, imm_offset, imm_size;
        std::uint8_t cond;                     // x86 condition code 0..15 for cond_jump
        std::array<std::uint8_t, 15> bytes;
    };
    class decoder {
      public:
        static auto open(isa mode) -> std::expected<decoder, error>;
        auto decode(std::uintptr_t address, std::span<const std::uint8_t> bytes) const -> std::expected<insn, error>;
        decoder(decoder &&) noexcept; auto operator=(decoder &&) noexcept -> decoder &; ~decoder();
    };
    auto native_isa() -> isa;
}
```

  The handle lifetime is one `cs_open` per hook creation, with `CS_OPT_DETAIL` on. There is no global handle and no `thread_local`.
  - `loop_like` covers `LOOP*`, `JCXZ`, `JECXZ` and `JRCXZ`.
  - `indirect_branch` covers `jmp/call r/m` without RIP-relative addressing. A RIP-relative `jmp [rip+x]` is `pc_rel_mem`.
  - x86 offsets come from `cs_x86.encoding` (`disp_offset`, `disp_size`, `imm_offset`, `imm_size`).
  - On first open, call `detail::mark_heap_in_use()`.

- [ ] **Step 1: Write failing tests** as a table-driven `TEST_CASE("decode x64")`. Each row gives bytes, address, then the expected length, kind, target and offsets:
  - `EB 05` at 0x1000 gives `rel_jump`, length 2, target 0x1007.
  - `E9 00 01 00 00` gives `rel_jump`, length 5, target `+0x105`, imm_offset 1, imm_size 4.
  - `E8 ..` gives `rel_call`.
  - `74 02` gives `cond_jump` with cond 4.
  - `0F 85 rel32` gives `cond_jump` with cond 5.
  - `48 8B 05 10 00 00 00` (`mov rax,[rip+0x10]`) gives `pc_rel_mem`, length 7, target `addr+7+0x10`, disp_offset 3, disp_size 4.
  - `FF 25 00 00 00 00` gives `pc_rel_mem`.
  - `C3` gives `ret`.
  - `E2 FE` gives `loop_like`.
  - `FF E0` gives `indirect_branch`.
  - `55` gives `plain`.
  - `0F 0B` (`ud2`) gives `plain`.
  - `FF FF` gives `errc::failed_to_decode`.

  Add a matching x86 table (`#ifdef SHNG_ARCH_X86`, mode `x86_32`): `E9`, `EB`, `74`, `C3`, `A1 imm32` (`plain`, since absolute addressing is not pc-relative).
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run on all four local presets. Expected: PASS.
- [ ] **Step 5:** Commit `feat: add capstone-backed decoder`.

### Task 8: x86 jump encoders and relocator

**Files:**
- Create: `src/arch/x86/jumps.{hpp,cpp}`, `src/arch/x86/relocate.{hpp,cpp}`, `tests/test_x86_relocate.cpp`

**Interfaces:**
- Consumes: `decode::insn` (Task 7).
- Produces:

```cpp
namespace shng::detail::x86 {
    inline constexpr std::size_t k_rel32_size = 5, k_abs_size = 14 /*x64: FF 25 00000000 + u64*/, k_hot_patch_size = 2;
    auto fits_rel32(std::uintptr_t from_next, std::uintptr_t to) -> bool;
    auto encode_jmp_rel32(std::uintptr_t at, std::uintptr_t to) -> std::expected<std::array<std::uint8_t, 5>, error>;
    auto encode_jmp_abs(std::uintptr_t to) -> std::array<std::uint8_t, k_abs_size>;   // x64; x86 uses rel32 always
    auto encode_short_jmp(std::int8_t rel) -> std::array<std::uint8_t, 2>;
    inline constexpr std::size_t k_max_reloc = 192;
    struct relocated {
        std::array<std::uint8_t, k_max_reloc> code{}; std::size_t size{};
        std::array<threads::ip_map, 16> maps{}; std::uint8_t map_count{};   // original insn start -> relocated start
    };
    /// Relocates `insns` (the stolen range [first.address, end)) to `dest`; branches into the stolen range are
    /// retargeted to their relocated copy; appends nothing after the last insn (caller adds the jump back).
    auto relocate(std::span<const decode::insn> insns, std::uintptr_t dest) -> std::expected<relocated, error>;
}
```

  Relocation rules:

| Instruction | Relocated form |
|---|---|
| Short or near `jmp` | rel32 if reachable, otherwise (x64) `FF 25` absolute |
| `call rel32` | `call rel32` if reachable, otherwise (x64) `FF 15 02 00 00 00; EB 08; <u64 target>` |
| `jcc` (short or near) | Near `0F 8x rel32` if reachable, otherwise the inverted short `jcc +14` over an absolute jmp |
| `pc_rel_mem` | Copy with the displacement rewritten; `errc::ip_relative_out_of_range` if the result does not fit int32 |
| `loop_like` | `errc::unsupported_instruction` |
| Everything else | Copied byte for byte |

  Output larger than `k_max_reloc` gives `errc::not_enough_space`.

- [ ] **Step 1: Write failing tests.** Decode the input with the Task 7 decoder, relocate to a chosen `dest`, then decode the output and check:
  - `short jmp widens to rel32`: `EB 10` at A relocated to A+0x1000 gives a single `E9` whose target is still A+0x12.
  - `jcc short widens to near`: `74 10` gives `0F 84`, same target.
  - `rip-relative displacement is rewritten`: `48 8B 05 <d>` keeps the same effective address.
  - `rip-relative out of range fails` (x64): dest = target + 3 GiB gives `errc::ip_relative_out_of_range`.
  - `far jmp uses absolute form` (x64): dest = target + 3 GiB, `E9` input gives `FF 25` with the u64 equal to the original target.
  - `internal branch into stolen range is retargeted` (Review Focus 5): `74 02 90 90 C3` (the jcc targets the `C3` inside the range) relocated gives a jcc whose target is the relocated `C3`.
  - `loop is rejected`: `E2 FE` gives `errc::unsupported_instruction`.
  - `ip maps cover every instruction start`: `map_count == insns.size()`, and each `from` is the original start.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run on all four local presets. Expected: PASS.
- [ ] **Step 5:** Commit `feat(x86): add jump encoders and relocator`.

### Task 9: Inline engine and `inline_hook`

**Files:**
- Create: `include/safetyhook-ng/detail/engine.hpp`, `src/engine/inline_engine.cpp`, `include/safetyhook-ng/policy/default_policies.hpp`, `include/safetyhook-ng/inline_hook.hpp`, `src/policy/common.cpp` (`threads::none`, `observer::none`, patch built-ins), `tests/test_inline_hook.cpp`

**Interfaces:**
- Consumes: Tasks 3-8.
- Produces:

```cpp
namespace shng::detail {
    struct inline_analysis {                      // decode-only, before allocation
        std::uintptr_t target; jump_form form;
        std::array<decode::insn, 8> insns; std::uint8_t insn_count;
        std::size_t patch_size;                   // bytes overwritten at target (hot_patch: 2 at target + 5 before)
        alloc::near_range trampoline_range;       // where the trampoline must live
        std::size_t trampoline_size;              // bytes to allocate
    };
    struct inline_plan {
        std::uintptr_t patch_address; std::size_t patch_size;   // hot_patch: target - 5, size 7
        std::array<std::uint8_t, 32> patch; std::array<std::uint8_t, 32> original;
        std::array<std::uint8_t, 256> trampoline; std::size_t trampoline_size;
        std::uintptr_t original_entry;            // trampoline address callers use as original()
        std::array<threads::ip_map, 16> maps; std::uint8_t map_count;   // target insn starts -> trampoline
    };
    SHNG_API auto analyze_inline(std::uintptr_t target, jump_form form) -> std::expected<inline_analysis, error>;
    SHNG_API auto plan_inline(const inline_analysis &a, std::uintptr_t destination,
                              const alloc::allocation &trampoline) -> std::expected<inline_plan, error>;
}
namespace shng {
    struct default_policies {
        using memory   = /* win_nt_fallback | posix_mprotect */;
        using threads  = /* threads::win_trap | threads::linux_signal_stop */;
        using alloc    = alloc::near;
        using patch    = patch::prefer_rel32;
        using observer = observer::none;
    };
    template<class Base, class M> struct with_memory   : Base { using memory = M; };
    template<class Base, class T> struct with_threads  : Base { using threads = T; };
    template<class Base, class A> struct with_alloc    : Base { using alloc = A; };
    template<class Base, class P> struct with_patch    : Base { using patch = P; };
    template<class Base, class O> struct with_observer : Base { using observer = O; };
    template<class P> concept policy_pack = memory::memory_policy<typename P::memory> && /* ...all five */;

    template<class Sig, policy_pack Policies = default_policies> class inline_hook;   // Sig = R(Args...), incl. calling-convention-qualified types
    template<class R, class... A, policy_pack P> class inline_hook<R(A...), P> {
      public:
        using fn_type = R (*)(A...);
        [[nodiscard]] static auto create(fn_type target, fn_type destination, const options &o = {}) -> std::expected<inline_hook, error>;
        [[nodiscard]] static auto create(void *target, fn_type destination, const options &o = {}) -> std::expected<inline_hook, error>;
        inline_hook() = default; inline_hook(inline_hook &&) noexcept; auto operator=(inline_hook &&) noexcept -> inline_hook &;
        ~inline_hook();                            // disables, then frees the trampoline (that order)
        [[nodiscard]] auto original() const -> fn_type;
        [[nodiscard]] auto target() const -> std::uintptr_t;
        [[nodiscard]] auto destination() const -> fn_type;
        [[nodiscard]] auto original_bytes() const -> std::span<const std::uint8_t>;
        [[nodiscard]] auto form() const -> jump_form;
        [[nodiscard]] auto enable() -> std::expected<void, error>;
        [[nodiscard]] auto disable() -> std::expected<void, error>;
        [[nodiscard]] auto enabled() const -> bool;
        void reset();
        explicit operator bool() const;
    };
}
namespace shng::patch {
    struct prefer_rel32 { static constexpr std::array forms{jump_form::rel32, jump_form::abs_indirect}; };   // x86: {rel32}
    struct rel32_only   { static constexpr std::array forms{jump_form::rel32}; };
    struct abs_only     { static constexpr std::array forms{jump_form::abs_indirect}; };                   // x64 only
    struct hot_patch_first { static constexpr std::array forms{jump_form::hot_patch, jump_form::rel32, jump_form::abs_indirect}; };
}
```

  Also provide `threads::none::run_frozen` (calls `fn` directly) and `observer::none`.

  `Sig` may carry a calling convention, for example `R __stdcall(A...)`. On x86, partial specializations are generated by a macro list over `__cdecl`, `__stdcall`, `__fastcall`, `__thiscall` and `__vectorcall` (MSVC and clang-cl), and over `__attribute__((stdcall))` and the like (GCC and Clang). On x64 these collapse to one type, so only the plain specialization exists there.

  `create` flow:
  1. For each `form` in `Policies::patch::forms`, run `analyze_inline`.
  2. `Policies::alloc::allocate(a.trampoline_size, a.trampoline_range, o)`.
  3. `plan_inline`.
  4. Copy the trampoline to `allocation.write` and run `os::flush_icache(exec)`.
  5. Unless `o.start_disabled`, run `enable()`.

  If a step fails, record an `attempt` (form, code, address), free the allocation and try the next form. If every form fails, return the last error with all its attempts. Upstream bug to avoid: it discards the rel32 error (inline_hook.cpp:218-222).

  `enable()` calls `Policies::threads::template run_frozen<Policies::memory>(maps, [&] { return memory::write(patch_address, patch); }, o)`, then `observer::on_patch`. `disable()` writes `original` back and passes the reversed maps (trampoline to target).

  Trampoline layout:
  - rel32 form: `[abs thunk to destination (x64 only, 14 bytes)][relocated code][jmp back to target+stolen]`.
  - The thunk exists only when the destination is out of rel32 reach.
  - `analyze_inline` computes `trampoline_range` as the intersection of `range_around(target, target, 2^31 - trampoline_size)` and the same range around every `pc_rel_mem` target. For `abs_indirect` with no `pc_rel_mem`, use `anywhere`.
  - Decoding stops once at least `patch_size` bytes are covered.
  - Hitting `ret`, `indirect_branch` or an unconditional `rel_jump` before that point gives `errc::not_enough_space`.
  - Hot patch needs the 5 bytes before `target` to be all `CC` or all `90`, and the first instruction to be at least 2 bytes. Otherwise that attempt fails with `errc::not_enough_space`.

- [ ] **Step 1: Write failing tests:** Every case here uses `with_threads<default_policies, threads::none>`, because thread policies come in Tasks 11 and 12. Create targets with `code_buffer`:

  | Test | Expectation |
  |---|---|
  | `hooks a compiled function` | A `[[gnu::noinline]]`/`__declspec(noinline)` `int add(int,int)` with a `volatile` sink. Hook it with a destination that returns `original()(a,b) * 10`. `add(1,2) == 30`. After `reset()`, `add(1,2) == 3`. |
  | `abs form installs` (x64) | `with_patch<..., abs_only>` gives `form() == jump_form::abs_indirect`, and the hook works. |
  | `every attempt is recorded` (x64) | `with_alloc<..., always_fail_alloc>` (a test-local policy returning `errc::no_memory_in_range`) gives `error().attempt_count == 2`, with forms `{rel32, abs_indirect}` and both codes `no_memory_in_range`. |
  | `hot patch over CC padding` | Bytes `CC CC CC CC CC 8B FF 55 8B EC 5D C3` (the target is offset 5, `mov edi,edi`). `hot_patch_first` gives `form() == hot_patch`, `original_bytes().size() == 7`, and calling the target reaches the destination. |
  | `function shorter than patch fails` (Review Focus 5) | Bytes `C3 CC CC CC CC CC CC CC CC CC CC CC CC CC CC` with `rel32_only` give `errc::not_enough_space`, and the target bytes are unchanged. |
  | `rip-relative target relocates` (x64) | Bytes for `mov eax,[rip+X]; ret`, with X pointing at a `constexpr` data word inside the same buffer. The hooked call through `original()` returns that word. |
  | `start_disabled does not patch` | `original_bytes()` equals the current target bytes. `enable()`, then `enabled() == true` and the bytes differ. |
  | `destructor restores before freeing` | Hook, destroy, then call the target and expect the original behavior (upstream bug: the stub was freed before unpatching). |
  | `observer sees patch and unpatch` | A test-local recording observer gets one `on_patch` with `kind == inline_hook` and `original == original_bytes()`, and one `on_unpatch`. |
  | `stdcall hook` (x86 only) | `inline_hook<int __stdcall(int)>` round-trips. |

- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement `analyze_inline`, `plan_inline`, the policy built-ins and `inline_hook`.
- [ ] **Step 4:** Run on all four local presets. Expected: PASS.
- [ ] **Step 5:** Commit `feat: add inline hook engine and inline_hook template`.

### Task 10: Freeze lock and batch

**Files:**
- Create: `src/engine/freeze_lock.cpp`, `include/safetyhook-ng/batch.hpp`, `tests/test_batch.cpp`
- Modify: `include/safetyhook-ng/detail/engine.hpp`, `include/safetyhook-ng/inline_hook.hpp` (add `friend class batch<P>`)

**Interfaces:**
- Produces:

```cpp
namespace shng::detail {
    SHNG_API void freeze_lock_acquire();   // process-wide, recursive for the owning thread; constinit atomic tid + count
    SHNG_API void freeze_lock_release();
}
namespace shng {
    template<policy_pack P = default_policies> class batch {
      public:
        template<class Sig> void add(inline_hook<Sig, P> &hook);    // hook must be created with start_disabled
        [[nodiscard]] auto enable() -> std::expected<void, error>;  // one run_frozen for all; all-or-nothing
        [[nodiscard]] auto disable() -> std::expected<void, error>;
      private:
        // fixed capacity 64 entries; add() beyond capacity is a precondition violation (assert)
    };
}
```

  Every thread policy's `run_frozen` holds the freeze lock for its whole duration. Rollback: if write k fails, rewrite the original bytes for 0..k-1 inside the same frozen section, then return the error.

- [ ] **Step 1: Write failing tests** (with `threads::none`, and a test-local `counting_threads` policy that counts `run_frozen` calls):
  - `batch enables all with one freeze`: three hooks, `batch.enable()`. Expect `counting_threads::calls == 1` and all three hooked.
  - `batch rolls back on failure`: the third hook uses a memory policy whose `write` fails on its address. Expect `enable()` to fail and the first two targets to have their original bytes.
  - `freeze lock is recursive for the owner`: acquire twice and release twice with no deadlock. A second thread acquiring while the first holds blocks until release; check with an atomic flag and a join.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run on all four local presets. Expected: PASS.
- [ ] **Step 5:** Commit `feat: add batch install and process-wide freeze lock`.

### Task 11: Windows thread policies (teammate `win`)

**Files:**
- Create: `src/policy/windows/trap.cpp`, `src/policy/windows/suspend_all.cpp`, `tests/test_threads.cpp` (shared with Task 12, `#ifdef` sections), `tests/support/spin_workers.hpp`
- Modify: `include/safetyhook-ng/policy/threads.hpp`

**Interfaces:**
- Consumes: `freeze_lock_*` (Task 10), `ip_map`.
- Produces:
  - `struct win_trap { template<memory::memory_policy M> static auto run_frozen(...) -> std::expected<void, error>; }`, with the non-template part `SHNG_API` in the .cpp. Behavior:
    - Register a VEH with refcounting. It is removed when the last trap ends (upstream bug: traps never removed).
    - `M::protect` the pages covering every `ip_map.from` range and the trampolines to `read|write`, without execute.
    - Run `fn`.
    - Restore the pages.
    - A faulting thread waits in the VEH (spin with `YieldProcessor`) until the section ends, then remaps its IP through `maps` and continues.
    - If the faulting thread is the installer itself, the VEH restores that page's original protection and returns `EXCEPTION_CONTINUE_EXECUTION` (Review Focus 1).
  - `template<enumerator E = enumerator::nt_get_next_thread> struct win_suspend_all`, with `enum class enumerator { nt_get_next_thread, toolhelp }`. Behavior:
    - Suspend every other thread, then re-enumerate until a pass suspends no new thread.
    - `GetThreadContext(CONTEXT_CONTROL)`, remap Rip/Eip through `maps`, `SetThreadContext`.
    - Run `fn`, then resume all.
    - Thread handles are stored in a growable array whose capacity is allocated from `shng::heap` before any suspend. If it must grow, resume everything, grow and restart, so no allocation happens while threads are suspended.
    - `nt_get_next_thread` is the default because Toolhelp may take the process heap lock.
    - If a thread is still running when `o.freeze_timeout_ms` expires, return `errc::thread_freeze_failed` after resuming all.

- [ ] **Step 1: Write failing tests** (`#ifdef SHNG_OS_WINDOWS`, policies `win_trap` and `win_suspend_all<>`, both enumerators):
  - `hooking a function other threads are spinning in`: 4 workers call a `code_buffer` target in a tight loop for 200 iterations of hook and unhook. No crash, and every call returns either the original or the hooked value.
  - `ip inside stolen bytes is moved to trampoline` (`suspend_all`): a worker parked by a `pause; jmp $-2` spin placed at offset 2 of the target; hook, then release the spin through a flag the trampoline copy also reads; the worker completes.
  - `trap policy survives target on installer page` (Review Focus 1): the target is a `code_buffer` region on the same page as a second function the installer calls from inside `fn` through a test memory policy wrapper. Expect install success.
  - `suspend_all no deadlock with heap-hammering threads` (Review Focus 2): 4 threads loop `HeapAlloc`/`HeapFree`; 100 hook/unhook cycles finish within 30 s.
  - `concurrent installs from two threads` (Review Focus 4): two threads each hook a different target 100 times; both succeed.
- [ ] **Step 2:** Run `ctest --preset wine-x64-debug -R threads`. Expected: FAIL.
- [ ] **Step 3:** Implement. Make `win_trap` the `default_policies::threads` on Windows.
- [ ] **Step 4:** Run on `wine-x64` and `wine-x86`, Debug and Release. Expected: PASS. If wine's VEH or `NtGetNextThread` differs from Windows, fix it, or mark the test `[!mayfail]` under wine only (detect with `wine_get_version` via `GetProcAddress`) and rely on the Windows CI job.
- [ ] **Step 5:** Commit `feat(windows): add trap and suspend_all thread policies`.

### Task 12: Linux `signal_stop` (teammate `linux`)

**Files:**
- Create: `src/policy/linux/signal_stop.cpp`, the Linux sections of `tests/test_threads.cpp`
- Modify: `include/safetyhook-ng/policy/threads.hpp`

**Interfaces:**
- Produces: `template<int Offset = 0> struct linux_signal_stop { template<memory::memory_policy M> static auto run_frozen(...); }`. Behavior:
  - Choose the first signal in `[SIGRTMIN + Offset, SIGRTMAX]` whose current disposition is `SIG_DFL`.
  - `sigaction` it with `SA_SIGINFO | SA_RESTART`, saving the old action.
  - Enumerate `/proc/self/task` with `open` and `getdents64` into a stack buffer, then `tgkill` every tid except `gettid()`.
  - The handler increments an `arrived` atomic, futex-waits on `release`, then remaps the `ucontext` IP (`REG_RIP`/`REG_EIP`) through the shared maps and returns.
  - The freezer waits until `arrived == signalled` or `o.freeze_timeout_ms` expires. Timeout gives `errc::thread_freeze_failed`. Either way, set `release`, wait for every handler to exit, and restore the old action.
  - Re-enumerate after the first wave to catch new threads (same loop rule as Task 11).
  - Make it `default_policies::threads` on Linux.

- [ ] **Step 1: Write failing tests** (`#ifdef SHNG_OS_LINUX`): the same first two tests as Task 11, plus:
  - `signal_stop no deadlock with malloc-hammering threads` (Review Focus 2): 4 threads loop `malloc`/`free`; 100 cycles finish in 30 s.
  - `signal_stop fails cleanly when a thread blocks the signal` (Review Focus 3): a worker calls `pthread_sigmask(SIG_BLOCK, all RT signals)` and spins. With `freeze_timeout_ms = 100`: `create` gives `errc::thread_freeze_failed` within 2 s, the target bytes are unchanged, the worker is still spinning, and the main thread joins it after setting the stop flag.
  - `signal_stop leaves host handlers alone`: install a handler on `SIGRTMIN`, hook, then expect `sigaction(SIGRTMIN)` still returns the host handler.
  - `concurrent installs from two threads` (Review Focus 4).
- [ ] **Step 2:** Run `ctest --preset linux-x64-gcc-debug -R threads`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run on `linux-x64-gcc`, `linux-x64-clang` and `linux-x86-gcc`. Expected: PASS 10 times in a row (`ctest --repeat until-fail:10`).
- [ ] **Step 5:** Commit `feat(linux): add signal_stop thread policy`.

### Task 13: Mid-hook stubs, context and stub generator

**Files:**
- Create: `include/safetyhook-ng/arch/x86/context.hpp`, `include/safetyhook-ng/context.hpp`, `src/arch/x86/stubs/{mid_win64,mid_win32,mid_sysv64,mid_sysv32}.S`, `tools/gen_stubs.py`, `src/arch/x86/stubs/mid_stubs.inc` (generated, committed)
- Modify: `.github/workflows/build.yml` (add the `stubs` job: run `python3 -I tools/gen_stubs.py --check`)

**Interfaces:**
- Produces:

```cpp
namespace shng::x86 {
    union xmm { std::uint8_t u8[16]; std::uint16_t u16[8]; std::uint32_t u32[4]; std::uint64_t u64[2]; float f32[4]; double f64[2]; };
    struct context64 { xmm xmm0, ..., xmm15;
                       std::uintptr_t rflags, r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rdx, rcx, rbx, rax, rbp, rsp, trampoline_rsp, rip; };
    struct context32 { xmm xmm0, ..., xmm7;
                       std::uintptr_t eflags, edi, esi, edx, ecx, ebx, eax, ebp, esp, trampoline_esp, eip; };
}
namespace shng { using context = /* x86::context64 | x86::context32 */; }
// mid_stubs.inc (generated):
namespace shng::detail::x86::stubs {
    struct stub { std::span<const std::uint8_t> bytes; std::size_t slot_callback, slot_user, slot_resume; };
    inline constexpr std::array<std::uint8_t, N> k_win64_bytes{...};  inline constexpr stub k_win64{...};
    // k_win32, k_sysv64, k_sysv32 likewise
}
```

  Stub contract (all four):
  - On entry, save every GPR, flags and the XMM registers into a `context` built on the stack, 16-byte aligned for the call.
  - `rsp` and `esp` hold the value at hook entry. `trampoline_rsp` points at a stack slot holding `rip`.
  - Call `callback(context *, user)` (`void (*)(context &, void *)`) through the absolute pointer in `slot_callback`. Win64 reserves 32 bytes of shadow space. SysV x64 first moves `rsp` down by 128 bytes to protect the red zone (upstream bug).
  - Restore the registers from `context`, then resume with `mov rsp, trampoline_rsp; ret`, where `rip` was initialized from `slot_resume` and may have been changed by the callback.
  - Slots are 8-byte absolute immediates (4 bytes on x86) inside the stub, at the recorded offsets.
  - `gen_stubs.py`:
    - Assembles each `.S` with `clang -c --target=<triple> -x assembler` (Intel syntax via `.intel_syntax noprefix`).
    - Extracts `.text` with `llvm-objcopy -O binary`.
    - Finds the slots by scanning for the marker immediates `0x1111111111111111`, `0x2222...` and `0x3333...` (32-bit on x86).
    - Writes `mid_stubs.inc`.
    - `--check` regenerates the file into memory and diffs it against the committed file, exiting with status 1 on any difference.
  - `static_assert(offsetof(context64, rip) == <value from the stub>)` sits in a test, as does `sizeof`.

- [ ] **Step 1:** Write the four `.S` files from scratch per the contract.
- [ ] **Step 2:** Run `python3 -I tools/gen_stubs.py`. Expected: writes `mid_stubs.inc` containing 4 stubs, each with 3 slot offsets.
- [ ] **Step 3:** Run `python3 -I tools/gen_stubs.py --check`. Expected: exit 0.
- [ ] **Step 4:** Commit `feat(x86): add mid-hook stubs, context and stub generator`.

### Task 14: `mid_hook`

**Files:**
- Create: `include/safetyhook-ng/mid_hook.hpp`, `src/engine/mid_engine.cpp`, `tests/test_mid_hook.cpp`

**Interfaces:**
- Consumes: Task 9 engine and policies, Task 13 stubs, `heap`.
- Produces:

```cpp
namespace shng {
    using mid_fn      = void (*)(context &);
    using mid_user_fn = void (*)(context &, void *user);
    template<policy_pack P = default_policies> class mid_hook {
      public:
        [[nodiscard]] static auto create(void *target, mid_fn fn, const options &o = {}) -> std::expected<mid_hook, error>;
        [[nodiscard]] static auto create(void *target, mid_user_fn fn, void *user, const options &o = {}) -> std::expected<mid_hook, error>;
        template<class F> requires std::invocable<F &, context &>
        [[nodiscard]] static auto create(void *target, F &&callable, const options &o = {}) -> std::expected<mid_hook, error>;
        // move-only; enable/disable/enabled/reset/target/original_bytes/operator bool as inline_hook
        ~mid_hook();   // disables, then frees stub, then frees the callable box
    };
}
namespace shng::detail {
    SHNG_API auto build_mid_stub(const alloc::allocation &stub, mid_user_fn fn, void *user,
                                 std::uintptr_t resume) -> std::expected<void, error>;   // copies + patches slots + flushes
    inline constexpr std::size_t k_mid_stub_alloc = 512;
}
```

  `create` flow:
  1. Allocate the stub with `P::alloc` in `analyze_inline(target, form).trampoline_range` for the first form.
  2. Create an internal `inline_hook<void(), P>` from target to stub with `start_disabled`.
  3. `build_mid_stub` with `resume = inner.original()`.
  4. Enable unless `start_disabled`.

  The `mid_fn` overload stores `fn` as `user` and uses a static adapter. A callable is moved into a box allocated from `heap` and invoked through a static template trampoline, without `std::function`. The observer gets `patch_kind::mid_hook`, not `inline_hook`.

- [ ] **Step 1: Write failing tests**, using `code_buffer` targets with known register use (x64 bytes for `mov eax, ecx/edi; add eax, 1; ret`, depending on ABI, built with `#ifdef`):
  - `callback modifies rax/eax before resume`: hook at the `add` instruction, the callback sets `ctx.rax = 41`, the call returns 42.
  - `callback reads argument register`: on Win64 `ctx.rcx`, on SysV `ctx.rdi`, on x86 read from `[esp+4]` via `ctx.esp`. Expect it to equal the passed argument.
  - `xmm0.f32[0] is writable` (PatchFix uses this 34 times): the target is `movss xmm0, xmm1; ret` hooked at `ret`; set `ctx.xmm0.f32[0] = 2.5f` and expect the result 2.5f.
  - `rip redirect via trampoline_rsp`: the callback sets `*reinterpret_cast<uintptr_t *>(ctx.trampoline_rsp)` to the address of an alternative `ret 7` sequence. Expect 7. This pins the resume contract the 5 PatchFix game sites rely on.
  - `sysv red zone survives` (Linux x64): the target writes `[rsp-8]`, the hook sits right after the write, and the target reads it back after the hook. Expect the value intact.
  - `user pointer and capturing lambda`: `create(target, [&count](context &) { ++count; })`; after 3 calls `count == 3`. Destroying the hook frees the box: `counting_heap` frees equal allocations (`[isolated]` binary).
  - `observer kind is mid_hook`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run on all four local presets. Expected: PASS.
- [ ] **Step 5:** Commit `feat: add mid_hook with context, user data and callable forms`.

### Task 15: `vmt_hook`, easy API, umbrella header

**Files:**
- Create: `include/safetyhook-ng/vmt_hook.hpp`, `src/engine/vmt_engine.cpp`, `include/safetyhook-ng/easy.hpp`, `include/safetyhook-ng.hpp`, `tests/test_vmt_hook.cpp`, `tests/test_easy.cpp`

**Interfaces:**
- Produces:

```cpp
namespace shng {
    template<class Sig, policy_pack P = default_policies> class vm_hook;    // Sig = R(Self*, A...)
    template<class R, class S, class... A, policy_pack P> class vm_hook<R(S *, A...), P> {
      public:
        [[nodiscard]] auto original() const -> R (*)(S *, A...);
        // move-only, keeps the vtable copy alive via intrusive refcount; reset()
    };
    template<policy_pack P = default_policies> class vmt_hook {
      public:
        [[nodiscard]] static auto create(void *object) -> std::expected<vmt_hook, error>;
        template<class Sig> [[nodiscard]] auto hook_method(std::size_t index, Sig *destination) -> std::expected<vm_hook<Sig, P>, error>;
        void apply(void *object);    // atomic_ref store of the vptr; observer::on_patch(kind vmt_slot)
        void remove(void *object);   // restores the original vptr if it still points at our copy
        ~vmt_hook();                 // removes from every applied object; fixed capacity 16 objects
    };
    template<class R, class... A> [[nodiscard]] auto hook(R (*target)(A...), R (*destination)(A...), const options &o = {})
        -> std::expected<inline_hook<R(A...)>, error>;
    [[nodiscard]] auto hook_mid(void *target, auto &&callback, const options &o = {});   // forwards to mid_hook<>::create
}
namespace shng::detail {
    struct vtable_block;   // refcount + copied table; allocated from heap
    SHNG_API auto copy_vtable(void *object) -> std::expected<vtable_block *, error>;
    SHNG_API void vtable_retain(vtable_block *); SHNG_API void vtable_release(vtable_block *);
    SHNG_API auto vtable_slot(vtable_block *, std::size_t index) -> void **;
}
```

  `copy_vtable` counts entries while `os::query` reports them executable, reusing the region from the previous probe. It copies a prefix of 1 slot under the MSVC ABI (`_MSC_VER` without `__clang__`, or with clang-cl) and 2 slots under Itanium (offset-to-top and RTTI). Storing a method pointer writes only the code-pointer word, regardless of `sizeof` the member-function pointer (upstream bug: vmt_hook.hpp:169).

- [ ] **Step 1: Write failing tests:**
  - `vmt hook redirects a virtual call`: on `struct base { virtual int f(int); virtual ~base(); }`, `hook_method<int(base *, int)>(0, &hooked)`, then `apply(&obj)`; `obj.f(1)` is hooked, and `original()(&obj, 1)` is the original.
  - `remove restores vptr`.
  - `vm_hook outlives vmt_hook`: destroy the vmt_hook first, then `vm_hook::original()` is still callable (the refcount keeps the copy).
  - `rtti still works on hooked object`, in a test TU built with RTTI: `typeid(obj)` matches before and after `apply`.
  - `easy hook deduces signature`: `auto h = shng::hook(&add, &add_hooked); REQUIRE(h);` and the call behaves hooked.
  - `umbrella header compiles alone`: a TU containing only `#include <safetyhook-ng.hpp>`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run on all four local presets. Expected: PASS.
- [ ] **Step 5:** Commit `feat: add vmt_hook, easy API and umbrella header`.

### Task 16: Consumer hardening: no-exceptions consumer, tidy and format clean

**Files:**
- Create: `tests/consumer/noexcept_consumer.cpp`
- Modify: `tests/CMakeLists.txt`

**Interfaces:**
- Produces: the target `safetyhook-ng.noexcept-consumer`, built with `-fno-exceptions -fno-rtti` (MSVC: `/EHs-c- /GR-`, `_HAS_EXCEPTIONS=0`). It includes the umbrella header, instantiates every hook template with `default_policies` and one custom pack, and runs one inline hook as a ctest.

- [ ] **Step 1:** Write the consumer. Build it. Expected: PASS on all four local presets, or fix the headers.
- [ ] **Step 2:** Run the format check and clang-tidy exactly as the CI jobs do. Expected: no output, exit 0. Fix the findings.
- [ ] **Step 3:** Commit `test: build a no-exceptions consumer and clear lint`.

### Task 17: Shared-library and module build forms

**Files:**
- Create: `module/safetyhook-ng.cppm`, `tests/consumer/shared_consumer.cpp`, `tests/consumer/module_consumer.cpp`
- Modify: `CMakeLists.txt`, `CMakePresets.json` (add `linux-x64-clang-shared`, `linux-x64-clang-module`, `windows-x64-shared`), `.github/workflows/build.yml`

**Interfaces:**
- Produces:
  - Shared (teammate `shared`):
    - `SHNG_SHARED=ON` builds `safetyhook-ng` as SHARED with hidden visibility.
    - Only `SHNG_API` symbols are exported. Check with `nm -D --defined-only | c++filt` (Linux) or `llvm-readobj --coff-exports` (Windows): no `std::` types in any exported signature except `std::expected`, `std::span` and `std::string_view`.
    - `shared_consumer` links it and runs one inline hook and one mid hook.
  - Module (teammate `module`):
    - With `SHNG_BUILD_MODULE=ON`, add the target `safetyhook-ng.module` with `FILE_SET CXX_MODULES`, `CXX_SCAN_FOR_MODULES ON`.
    - `export module shng;` with a global module fragment that includes the umbrella header, then `export namespace shng { using shng::inline_hook; ... }` for every public name.
    - Macros stay in `config.hpp`; consumers that need them include it.
    - `module_consumer` runs `import shng;` and runs one hook.

- [ ] **Step 1:** Shared: add the option wiring and preset; write `shared_consumer`; build `linux-x64-clang-shared`. Expected: PASS. Run the export check command. Expected: no disallowed `std::` symbols.
- [ ] **Step 2:** Module: add the target and preset; write `module_consumer`; build `linux-x64-clang-module` (Ninja, clang 22). Expected: PASS.
- [ ] **Step 3:** Add CI jobs for both presets plus `windows-x64-shared`.
- [ ] **Step 4:** Commit `build: add shared-library build form` and `build: add C++ module build form` (two commits, one per teammate).

### Task 18: Acceptance: migrate PatchFix

**Files (in `../AC.Rogue.PatchFix`, on new local branch `refactor/safetyhook-ng`, never pushed):**
- Modify: `cmake/deps/safetyhook.cmake` becomes `cmake/deps/safetyhook-ng.cmake`, using FetchContent from the local path with `-DFETCHCONTENT_SOURCE_DIR_SAFETYHOOK-NG=../SafetyHook++` documented.
- Delete: `cmake/patches/safetyhook-nt-protect.patch` (`memory::win_nt_fallback` covers it).
- Modify:
  - `core/include/core/mem/hook.hpp` (`Registers = shng::context`).
  - `core/src/mem/hook.cpp` (error handling via `shng::to_string` and attempts).
  - `core/src/mem/trampoline_pool.cpp` (becomes a thin call to `shng::alloc::reserve_pool(range_around(lo, hi, 1u << 31), k_size)`, using `alloc::pool` or `near`).
  - `core/include/core/diagnostics/seh_guard.hpp`.
  - `core/src/diagnostics/unhandled_filter.cpp` and `core/src/vmp/integrity_bypass.cpp` (typed `inline_hook<... __stdcall ...>` with `original()`).
  - `tests/test_trampoline_pool.cpp`.
  - The `.clang-format` category `safetyhook` becomes `safetyhook-ng`.
  - Wire PatchFix's patch registry in as an observer policy in a PatchFix-local policy pack.

- [ ] **Step 1:** In PatchFix: `git switch -c refactor/safetyhook-ng`.
- [ ] **Step 2:** Make the changes above. `games/` must need zero edits. If any game file needs an edit, stop and report: it means the resume contract or the Context names were broken.
- [ ] **Step 3:** Run `cmake --preset wine-x64 && cmake --build --preset wine-x64-release && ctest --test-dir build/x64 -C Release --output-on-failure`, and the same for x86. Expected: PASS.
- [ ] **Step 4:** Commit in PatchFix with `refactor(mem): move hooking onto safetyhook-ng`. Do not push.
- [ ] **Step 5:** In safetyhook-ng, fix any library defects found, each as its own `fix:` commit on `feat/step1`, with a regression test.

---

## Spec coverage check

| Spec item | Task |
|---|---|
| Naming, layout, PatchFix style, MIT | 1 |
| Errors (flat, attempts, to_string), heap hook, CS_OPT_MEM only on set_heap | 2, 7 |
| os.hpp native shape, W^X-ready allocation, upstream Linux/Windows bugs | 3-6 |
| Memory axis built-ins and fallback chain | 4, 5 |
| Alloc axis near/pool/user, 16-byte alignment, allocation-free free path | 6 |
| Capstone behind the interface, per-call handle, ISA mode per address | 7 |
| x86 relocator rules | 8 |
| Patch axis rel32/abs/hot_patch, attempts recorded, static policy packs | 9 |
| Batch install | 10 |
| Thread axis: trap (default Windows), suspend_all, signal_stop (default Linux) | 11, 12 |
| Stubs offline-assembled, red zone, Context names, resume contract | 13, 14 |
| Mid-hook callback forms without std::function | 14 |
| VMT hook with intrusive refcount | 15 |
| Observer axis | 9, 14, 15, 18 |
| No-exceptions/no-RTTI, no allocating std types in API | 1, 16, 17 |
| Shared library and module | 17 |
| PatchFix acceptance | 18 |
