# safetyhook-ng Step 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add pointer-slot, IAT/EAT (PE), GOT (ELF) and call-site hooks on top of step 1.

**Architecture:** One common slot engine handles the slot hooks. It protects the slot through the memory policy, stores with an atomic CAS, and restores the original protection. Each new hook type is a thin template that finds the slot (pointer, IAT, EAT RVA, GOT entries) and owns an instance of the slot engine. The call-site hook reuses the step-1 decoder, jump encoders, allocator and freezing thread policy.

**Tech Stack:** As in step 1: C++23, CMake, Capstone 6, Catch2.

**Spec:** `docs/superpowers/specs/2026-11-29-safetyhook-ng-step2-design.md`; the parent spec is `docs/superpowers/specs/2026-11-28-safetyhook-ng-design.md`.

## Global Constraints

The step-1 plan's Global Constraints still apply, with these step-1 rulings:
- The Windows default thread policy is `threads::win_suspend_all<>`.
- `alloc::near` is spelled `alloc::nearby`.
- `options::lock_timeout_ms` exists.
- Library code builds with `-fno-exceptions -fno-rtti`, with no global constructors and no allocating std types in public signatures.
- Freezing policies call `M::prepare()` before freezing.
- Allocation happens before a freeze and freeing after it.

New for step 2:
- Slot writes are `std::atomic_ref<std::uintptr_t>` stores (release) for pointer slots and `std::atomic_ref<std::uint32_t>` for EAT RVAs, done between `P::memory::protect` and `P::memory::restore`.
- Removal is a compare-exchange from our value back to the original. If the slot no longer holds our value, it is left untouched and `reset` returns normally.
- `patch_kind` gains `pointer_slot`, `import_slot`, `export_slot` and `call_site`, appended after `vmt_slot`.
- Each new public header gets `///` docs covering lifetime, stacking order (reverse-order removal) and threading (slot hooks need no freeze).
- Each new header is added to the umbrella header, the module export list, and the noexcept consumer instantiations.

## Review Focus

1. **A slot whose page is read-only** (full RELRO GOT, re-protected IAT). The hook must install, and the page's protection must come back exactly as before. Test it in Tasks 1, 3 and 4.
2. **Another hook replaced the slot after ours.** Our reset must not clobber it. Test it in Task 1.
3. **A lazily bound GOT slot that still points at the PLT stub.** `original()` must not call back through the stub, because that would re-resolve and overwrite our hook. Test it in Task 4 with a partial-RELRO, lazy-binding helper executable or library.
4. **A call-site destination beyond rel32 reach** (x64). It must go through a near thunk. Test it in Task 2.
5. **A forwarded export, an ordinal import, or a missing symbol.** Each must return a clear error and leave nothing patched. Test them in Task 3.

---

### Task 1: patch_kind values and `pointer_hook`

**Files:** Modify `include/safetyhook-ng/policy/observer.hpp`. Create `include/safetyhook-ng/pointer_hook.hpp`, `src/engine/slot_engine.cpp`, `include/safetyhook-ng/detail/slot.hpp` and `tests/test_pointer_hook.cpp`. Update the umbrella header, the module, the noexcept consumer and `CMakeLists.txt`/`tests/CMakeLists.txt`.

**Interfaces:**

```cpp
namespace shng {
    // patch_kind: append pointer_slot, import_slot, export_slot, call_site
    template<class Sig, policy_pack P = default_policies> class pointer_hook;   // Sig = R(A...), calling-convention specializations as inline_hook
    template<class R, class... A, policy_pack P> class pointer_hook<R(A...), P> {
      public:
        using fn_type = R (*)(A...);
        [[nodiscard]] static auto create(fn_type *slot, fn_type destination, const options &o = {}) -> std::expected<pointer_hook, error>;
        [[nodiscard]] static auto create(void *slot, fn_type destination, const options &o = {}) -> std::expected<pointer_hook, error>;
        [[nodiscard]] auto original() const -> fn_type;      // value the slot held at create
        [[nodiscard]] auto slot() const -> std::uintptr_t;
        [[nodiscard]] auto enable() -> std::expected<void, error>;
        [[nodiscard]] auto disable() -> std::expected<void, error>;   // CAS back; no-op success if slot no longer ours
        [[nodiscard]] auto enabled() const -> bool;
        void reset();  explicit operator bool() const;  // move-only
    };
}
namespace shng::detail {
    // Non-template engine: write `desired` into a pointer-sized (or 4-byte) slot iff it holds `expected`.
    // Templates pass P::memory::protect/restore through function_ref so the engine stays non-template.
    struct slot_io { function_ref<std::expected<memory::restore_token, error>(std::uintptr_t, std::size_t, os::access)> protect;
                     function_ref<void(const memory::restore_token &)> restore; };
    SHNG_API auto slot_cas(std::uintptr_t slot, std::uintptr_t expected, std::uintptr_t desired, const slot_io &io) -> std::expected<bool, error>;  // true = swapped
    SHNG_API auto slot_cas32(std::uintptr_t slot, std::uint32_t expected, std::uint32_t desired, const slot_io &io) -> std::expected<bool, error>;
}
```

The observer fires with kind `pointer_slot`, the slot address, and the old and new value bytes. A null slot or a null destination returns `errc::invalid_argument`. A misaligned slot also returns `errc::invalid_argument`, because the atomic store requires natural alignment.

- [ ] Failing tests:
  - `pointer hook swaps a function pointer variable`: call through the variable to get the hooked value; `original()` gives the original value; `reset()` restores it.
  - `read-only slot installs and keeps protection`: the slot is on a page from `os::allocate(read)`; after enable and after reset, `os::query` reports read-only.
  - `reset leaves a slot another hook replaced`: hook A, then hook B on the same slot; reset A first. The slot still points at B's destination, and a later reset of B restores the original.
  - `misaligned slot is rejected`.
  - `observer sees pointer_slot`.
- [ ] Implement, then verify on linux-x64-clang, linux-x64-gcc, linux-x86-gcc, wine-x64 and wine-x86 (Debug). Check that format and the CI tidy step pass.
- [ ] Commit `feat: add pointer_hook for function-pointer slots`.

### Task 2: `call_site_hook` (x86/x64)

**Files:** Create `include/safetyhook-ng/call_site_hook.hpp`, `src/engine/call_site_engine.cpp` and `tests/test_call_site_hook.cpp`. Update the umbrella, the module and the consumer.

**Interfaces:**

```cpp
namespace shng {
    template<class Sig, policy_pack P = default_policies> class call_site_hook;   // same specialization scheme
    template<class R, class... A, policy_pack P> class call_site_hook<R(A...), P> {
      public:
        using fn_type = R (*)(A...);
        [[nodiscard]] static auto create(void *site, fn_type destination, const options &o = {}) -> std::expected<call_site_hook, error>;
        [[nodiscard]] auto original() const -> fn_type;  // old branch target
        [[nodiscard]] auto site() const -> std::uintptr_t;
        // enable / disable / enabled / reset / operator bool / move-only as pointer_hook
    };
}
namespace shng::detail {
    struct call_site_plan { std::uintptr_t site; std::uintptr_t disp_address; std::uint32_t old_disp; std::uint32_t new_disp;
                            std::uintptr_t old_target; bool needs_thunk; std::array<std::uint8_t, 16> thunk; std::size_t thunk_size; };
    SHNG_API auto analyze_call_site(std::uintptr_t site) -> std::expected<decode::insn, error>;  // must be rel_call or rel_jump with imm_size 4 (rel8 jmp -> invalid_argument)
    SHNG_API auto plan_call_site(const decode::insn &i, std::uintptr_t destination, const alloc::allocation *thunk) -> std::expected<call_site_plan, error>;
}
```

The flow follows inline_hook's ordering: analyze, then allocate a thunk within `range_around(site, site, 2^31 - 16)` only when the destination is out of reach, then plan. Inside `P::threads::run_frozen` (empty maps), `P::memory::write` writes the 4 displacement bytes, followed by the observer with kind `call_site`. Disable writes `old_disp` back the same way, then frees the thunk after the thaw.

- [ ] Failing tests:
  - `call rel32 redirect`: a code_buffer with `E8 rel32 -> f; C3` is redirected to g. Calling the buffer runs g, `original()` == f, and after reset it runs f again.
  - `jmp rel32 redirect`.
  - `far destination uses a thunk` (x64): the destination is 3 GiB away. Simulate this with a code_buffer allocated far away, or skip if unavailable and say so.
  - `non-branch site rejected`: `invalid_argument`, and the bytes are unchanged.
  - `short jmp rejected`.
- [ ] Implement, verify on the same 5 presets, and commit `feat(x86): add call_site_hook`.

### Task 3: PE import/export hooks (Windows) - teammate `win`

**Files:** Create `include/safetyhook-ng/iat_hook.hpp`, `include/safetyhook-ng/eat_hook.hpp`, `src/os/windows/pe.cpp`, `src/os/windows/pe.hpp`, `tests/test_pe_hooks_windows.cpp` and `tests/support/pe_export_dll.cpp` (a test DLL exporting `int __cdecl shng_test_export(int)` and a forwarder `shng_test_forward` -> `kernel32.GetTickCount`). Wire them into `cmake/sources-windows.cmake` and `tests/windows.cmake`. Add both public headers to the umbrella and the module only under `SHNG_OS_WINDOWS`.

**Interfaces:**

```cpp
namespace shng::pe {   // public helpers, SHNG_API
    SHNG_API auto module_base(const char *module_name /* nullptr = main exe */) -> std::expected<std::uintptr_t, error>;
    SHNG_API auto find_import(std::uintptr_t module, std::string_view dll, std::string_view symbol) -> std::expected<void **, error>;   // dll case-insensitive
    SHNG_API auto find_import(std::uintptr_t module, std::string_view dll, std::uint16_t ordinal) -> std::expected<void **, error>;
    SHNG_API auto find_export_rva(std::uintptr_t module, std::string_view symbol) -> std::expected<std::uint32_t *, error>;  // forwarder -> invalid_argument
}
namespace shng {
    template<class Sig, policy_pack P = default_policies> class iat_hook;   // wraps pointer_hook<Sig, P>, observer kind import_slot
    //   static create(std::uintptr_t module, std::string_view dll, std::string_view symbol, fn_type dest, const options & = {})
    //   static create(std::uintptr_t module, std::string_view dll, std::uint16_t ordinal, fn_type dest, const options & = {})
    template<class Sig, policy_pack P = default_policies> class eat_hook;   // thunk within [base, base + 4 GiB), RVA swap via slot_cas32, kind export_slot
    //   static create(std::uintptr_t module, std::string_view symbol, fn_type dest, const options & = {})
    //   original() returns base + old RVA
}
```

PE parsing must work on images mapped by the loader: use `IMAGE_DIRECTORY_ENTRY_IMPORT` and the thunk arrays, comparing names through OriginalFirstThunk when it is present. Every RVA is bounds-checked against SizeOfImage, so a bad image gives `errc::invalid_argument` rather than a crash.

- [ ] Failing tests (wine-x64 and wine-x86):
  - `iat hook redirects the test exe's import of kernel32!GetCurrentProcessId`: calling `GetCurrentProcessId()` returns 4242, `original()` returns the real pid, and reset restores it.
  - `iat by ordinal`: use an import of the test DLL by ordinal, declared in a `.def` file or with `#pragma comment(linker, ...)`, or another approach that compiles under clang-cl; skip with an explanation if impossible.
  - `eat hook changes GetProcAddress result`: on pe_export_dll, `GetProcAddress` returns the thunk, calling it gives the hooked result, `original()` gives the original, and after reset GetProcAddress returns the original address.
  - `forwarded export rejected`.
  - `missing symbol gives errc::invalid_argument and nothing patched`.
- [ ] Commit `feat(windows): add iat_hook and eat_hook`.

### Task 4: ELF GOT hooks (Linux) - teammate `linux`

**Files:** Create `include/safetyhook-ng/got_hook.hpp`, `src/os/linux/elf.cpp`, `src/os/linux/elf.hpp`, `tests/test_got_hook_linux.cpp` and `tests/support/got_lazy_lib.cpp` (a shared library built with `-Wl,-z,lazy -Wl,-z,norelro` that calls a libc function through its PLT and exposes `int got_lazy_call()`). Wire them into `cmake/sources-linux.cmake` and `tests/linux.cmake`. Add the header to the umbrella and the module under `SHNG_OS_LINUX`.

**Interfaces:**

```cpp
namespace shng::elf {
    SHNG_API auto module_base(const char *path_suffix /* nullptr = main exe */) -> std::expected<std::uintptr_t, error>;   // dl_iterate_phdr
    struct got_slots { std::array<void **, 4> slots{}; std::uint8_t count{}; };
    SHNG_API auto find_got(std::uintptr_t module, std::string_view symbol) -> std::expected<got_slots, error>;  // JUMP_SLOT + GLOB_DAT (x64 RELA, x86 REL)
}
namespace shng {
    template<class Sig, policy_pack P = default_policies> class got_hook;   // owns up to 4 slot swaps, all-or-nothing install, kind import_slot
    //   static create(std::uintptr_t module, std::string_view symbol, fn_type dest, const options & = {})
    //   original(): slot value if outside the module's own mapping, else dlsym(RTLD_DEFAULT, symbol)
}
```

Parse `PT_DYNAMIC` from the `dl_iterate_phdr` program headers. Reading DT_JMPREL, DT_PLTRELSZ, DT_PLTREL, DT_RELA/DT_REL, DT_RELASZ/DT_RELSZ, DT_SYMTAB and DT_STRTAB needs care, because glibc may already have relocated some d_ptr values (`l_addr` + value). Handle both relocated and unrelocated forms, and check every pointer against the module's mapped segments. `dlsym` is only called at create, which is outside any freeze, so linking `-ldl` is allowed; it is a no-op on glibc 2.34+.

- [ ] Failing tests (linux-x64-gcc, linux-x64-clang, linux-x86-gcc):
  - `got hook redirects the test exe's getpid`: the call through the PLT returns 4242, `original()` returns the real pid, and reset restores it. Run under the default link flags and also in a target linked `-Wl,-z,now -Wl,-z,relro` (full RELRO); add a second small test executable if needed.
  - `lazy slot original does not re-resolve over the hook`: hook `got_lazy_lib`'s first-use symbol before its first call, call `got_lazy_call()` (hooked), then `original()` twice. The hook is still installed afterwards.
  - `missing symbol gives errc::invalid_argument`.
- [ ] Commit `feat(linux): add got_hook`.

### Task 5: Integration and docs

**Files:** Update `include/safetyhook-ng.hpp`, `module/safetyhook-ng.cppm`, `tests/consumer/noexcept_consumer.cpp` and `tests/consumer/shared_consumer.cpp` (one pointer_hook), and the CI workflow if it needs anything new.

- [ ] Check the module and the shared build export lists. Run the full step-1 matrix: 14 configs plus the stubs check, format and the tidy step.
- [ ] Commit `build: expose step 2 hooks in the module and consumers`.

## Execution notes

Tasks 1 and 2 run sequentially (lead). Tasks 3 and 4 then run in parallel as worktree teammates on disjoint files. Each teammate adds its header to the umbrella and the module inside its own OS-specific `#if` block, and the controller resolves the textual merge. Task 5 runs last.
