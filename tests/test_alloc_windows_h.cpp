// <windows.h> must come first: it defines `near` and `far` as empty macros, and the alloc header
// has to stay usable after it.
#include <windows.h>

#include <shng/policy/alloc.hpp>

static_assert(shng::alloc::alloc_policy<shng::alloc::nearby>);
