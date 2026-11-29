#pragma once

#include <sys/types.h>
// sys/types.h first: sys/syscall.h needs its types on FreeBSD.
#include <sys/syscall.h>
#include <unistd.h>

namespace shng::detail::posix {
    /// The calling process's pid, asked of the kernel through syscall(2). A statically linked
    /// copy of the library calls getpid through its host module's GOT, which a got_hook on
    /// getpid redirects. Async-signal-safe.
    inline auto self_pid() -> pid_t {
        return static_cast<pid_t>(::syscall(SYS_getpid));
    }
} // namespace shng::detail::posix
