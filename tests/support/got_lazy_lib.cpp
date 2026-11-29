// Linked with lazy binding and without RELRO, so the GOT slot for getppid points back into this
// library's PLT until got_lazy_call runs for the first time.
#include <unistd.h>

extern "C" [[gnu::visibility("default")]] auto got_lazy_call() -> int {
    return static_cast<int>(::getppid());
}
