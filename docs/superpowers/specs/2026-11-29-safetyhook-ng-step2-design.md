# safetyhook-ng step 2 design: table and pointer hooks

Build-order step 2 from `2026-11-28-safetyhook-ng-design.md`. These hooks patch a data word or a single branch displacement rather than stealing instructions, so most of the work is the same on every architecture. They are the cheapest hooks to install and the hardest to detect by code-integrity checks, and they also serve as the fallback when a function is too short for an inline hook.

## Goals

- `pointer_hook<Sig, P>`: replace a pointer-sized slot holding a function address. Examples are a global function pointer, a callback table entry, or an IAT/GOT slot.
- `iat_hook<Sig, P>` (Windows, PE): hook one module's import of `dll!symbol` (by name or ordinal) by rewriting its IAT slot.
- `eat_hook<Sig, P>` (Windows, PE): hook a module's export so that later `GetProcAddress` calls resolve to the hook.
- `got_hook<Sig, P>` (Linux, ELF): hook one module's dynamic-linker slots for `symbol` (JUMP_SLOT and GLOB_DAT) by rewriting the GOT.
- `call_site_hook<Sig, P>` (x86/x64 now, other architectures in their own steps): redirect one `call rel32` / `jmp rel32` instruction to a new target.

## Non-goals

- Delay-load imports and bound imports.
- Forwarded exports, which return `errc::invalid_argument`.
- ELF `dlopen` notifications: hooks apply to modules that are already loaded.
- macOS.

## Decisions (controller calls, made under the standing goal; recorded for the user)

Reviewed with the user on 2026-12-07: compare-exchange removal (stacked slots are reset in reverse order) confirmed.

- **Writes go through the memory policy.** Slots may be read-only, as with full RELRO or an IAT after the loader re-protects it. The value itself is stored with `std::atomic_ref<std::uintptr_t>` (release). `P::memory::protect` makes the slot writable first, and `P::memory::restore` puts the protection back. Slot hooks do not freeze threads: a pointer-sized aligned store is atomic on every target, and a reader sees either the old or the new pointer.
- **Removal uses compare-exchange.** Reset restores the original value only if the slot still holds our destination. Otherwise someone else replaced the slot, so we leave it alone; this is documented as reverse-order removal for stacked slot hooks.
- **Call-site hooks freeze threads.** They overwrite 4 bytes inside an instruction, so they go through `P::threads::run_frozen` with an empty map set: no instruction is stolen, so no IP needs remapping. When the destination is out of rel32 reach, the displacement targets a thunk allocated with `P::alloc` within reach. The thunk is an absolute jump. `original()` returns the old branch target.
- **`eat_hook` needs a thunk inside the module's RVA space.** It allocates within `[module_base, module_base + 4 GiB)` and stores the thunk's RVA in the export address table with a 32-bit atomic store. Forwarders, where the RVA points inside the export directory, are rejected.
- **`got_hook` reads `original` from the slot.** On ELF the slot of a lazily bound symbol may still point at the PLT stub. If the slot points inside the hooked module itself, `original()` resolves the symbol with `dlsym(RTLD_DEFAULT, symbol)` instead, and the docs state this. All matching JUMP_SLOT and GLOB_DAT slots in the module are patched, up to 4.
- **New observer kinds.** `patch_kind` gains `pointer_slot`, `import_slot`, `export_slot` and `call_site`, appended so existing values are unchanged.
- **Module lookup.** On Windows, modules are named by `HMODULE`/base address, with a helper that looks up by module name. On Linux, by base address or module path suffix, with `nullptr` meaning the main executable, via `dl_iterate_phdr`.
- **Shared policy packs.** Every new hook type takes the same `policy_pack` and `options` as the existing hooks, and the same move-only RAII shape with `operator bool`, `reset()` and leak-on-failed-restore.

## Verification

- Every new hook is tested by calling through the patched slot or call site, checking `original()`, and checking restore. These run on linux-x64 (gcc and clang), linux-x86, wine-x64 and wine-x86.
- IAT is tested on the test executable's own import, and EAT on a small test DLL.
- GOT is tested on the test executable's libc import under both partial and full RELRO.
- The full step-1 matrix must stay green.
