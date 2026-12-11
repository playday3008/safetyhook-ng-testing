// C++ module interface for safetyhook-ng. The headers stay the single source of truth: they are
// included in the global module fragment and every public name is re-exported below. Macros
// (SHNG_API, SHNG_ARCH_*, SHNG_OS_*, SHNG_HAS_HARDWARE_BREAKPOINTS, and SHNG_MID_CC for
// mid_user_fn callbacks) do not cross a module boundary; include <shng/config.hpp> alongside
// `import shng;` where they are needed.
module;

#include <shng.hpp>

export module shng;

export namespace shng {
    using shng::arena;
    using shng::attempt;
    using shng::batch;
    using shng::call_site_hook;
    using shng::current_heap;
    using shng::default_policies;
    using shng::errc;
    using shng::error;
    using shng::heap;
    using shng::hook;
    using shng::inline_hook;
    using shng::jump_form;
    using shng::options;
    using shng::patch_kind;
    using shng::pointer_hook;
    using shng::policy_pack;
    using shng::set_heap;
    using shng::to_string;
    using shng::vm_hook;
    using shng::vmt_hook;
    using shng::with_alloc;
    using shng::with_memory;
    using shng::with_observer;
    using shng::with_patch;
    using shng::with_threads;
} // namespace shng

export namespace shng {
    using shng::breakpoint_hook;
    using shng::breakpoint_kind;
    using shng::context;
    using shng::hook_breakpoint;
    using shng::hook_mid;
    using shng::mid_fn;
    using shng::mid_hook;
    using shng::mid_user_fn;
} // namespace shng

#if defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_X64)
export namespace shng::x86 {
    using shng::x86::xmm;
#    ifdef SHNG_ARCH_X64
    using shng::x86::context64;
#    else
    using shng::x86::context32;
#    endif
} // namespace shng::x86
#endif

#ifdef SHNG_ARCH_ARM64
export namespace shng::arm64 {
    using shng::arm64::context;
    using shng::arm64::qreg;
} // namespace shng::arm64
#endif

#ifdef SHNG_ARCH_RV64
export namespace shng::rv64 {
    using shng::rv64::context;
    using shng::rv64::freg;
} // namespace shng::rv64
#endif

#ifdef SHNG_ARCH_ARM32
export namespace shng::arm32 {
    using shng::arm32::context;
    using shng::arm32::dreg;
} // namespace shng::arm32
#endif

#if defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD)
export namespace shng {
    using shng::got_hook;
} // namespace shng

export namespace shng::elf {
    using shng::elf::find_got;
    using shng::elf::got_slots;
    using shng::elf::max_got_slots;
    using shng::elf::module_base;
} // namespace shng::elf
#endif

#ifdef SHNG_OS_WINDOWS
export namespace shng {
    using shng::eat_hook;
    using shng::iat_hook;
} // namespace shng

export namespace shng::pe {
    using shng::pe::find_export_rva;
    using shng::pe::find_import;
    using shng::pe::module_base;
} // namespace shng::pe
#endif

export namespace shng::os {
    using shng::os::access;
    using shng::os::allocate;
    using shng::os::allocate_at;
    using shng::os::flush_icache;
    using shng::os::free;
    using shng::os::has;
    using shng::os::info;
    using shng::os::query;
    using shng::os::region;
    using shng::os::system_info;
    using shng::os::operator|;
    using shng::os::operator&;
    using shng::os::operator~;
} // namespace shng::os

export namespace shng::alloc {
    using shng::alloc::alloc_policy;
    using shng::alloc::allocation;
    using shng::alloc::anywhere;
    using shng::alloc::near_range;
    using shng::alloc::nearby;
    using shng::alloc::pool;
    using shng::alloc::range_around;
    using shng::alloc::reserve_pool;
    using shng::alloc::user;
} // namespace shng::alloc

export namespace shng::memory {
    using shng::memory::memory_policy;
    using shng::memory::restore_token;
#ifdef SHNG_OS_WINDOWS
    using shng::memory::win_nt;
    using shng::memory::win_nt_fallback;
    using shng::memory::win_nt_write;
    using shng::memory::win_virtual;
    using shng::memory::win_write_process_memory;
#elifdef SHNG_OS_LINUX
    using shng::memory::linux_proc_self_mem;
    using shng::memory::linux_raw_syscall;
    using shng::memory::posix_mprotect;
#elifdef SHNG_OS_FREEBSD
    using shng::memory::freebsd_procfs_mem;
    using shng::memory::freebsd_raw_syscall;
    using shng::memory::posix_mprotect;
#endif
} // namespace shng::memory

export namespace shng::threads {
    using shng::threads::ip_map;
    using shng::threads::none;
    using shng::threads::platform_default;
    using shng::threads::thread_policy;
#ifdef SHNG_OS_WINDOWS
    using shng::threads::enumerator;
    using shng::threads::win_suspend_all;
    using shng::threads::win_trap;
#elifdef SHNG_OS_LINUX
    using shng::threads::linux_signal_stop;
#elifdef SHNG_OS_FREEBSD
    using shng::threads::freebsd_signal_stop;
#endif
} // namespace shng::threads

export namespace shng::patch {
#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || \
    defined(SHNG_ARCH_ARM32)
    using shng::patch::abs_only;
#endif
    using shng::patch::hot_patch_first;
    using shng::patch::patch_policy;
    using shng::patch::prefer_rel32;
    using shng::patch::rel32_only;
} // namespace shng::patch

export namespace shng::observer {
    using shng::observer::none;
    using shng::observer::observer_policy;
} // namespace shng::observer

// Custom thread policies take their callback as a function_ref.
export namespace shng::detail {
    using shng::detail::function_ref;
} // namespace shng::detail
