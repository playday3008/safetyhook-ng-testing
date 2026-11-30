#include <cstdint>

#include <unistd.h>

// Data words that hold getpid's address without being GOT slots: a function pointer, and the
// address one past it, which needs an addend. On ARM32 the linker emits R_ARM_ABS32 for both,
// on x86 R_386_32, on x64 R_X86_64_64 and on ARM64 R_AARCH64_ABS64. got_data_call reaches
// getpid through the PLT and its GOT slot.
extern "C" {
[[gnu::visibility("default")]] pid_t (*got_data_fn)() = &getpid;
[[gnu::visibility("default")]] std::uintptr_t got_data_past =
    reinterpret_cast<std::uintptr_t>(&getpid) + 1;

[[gnu::visibility("default")]] auto got_data_call() -> pid_t {
    return getpid();
}
}
