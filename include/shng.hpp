#pragma once

#include <shng/batch.hpp>
#include <shng/breakpoint_hook.hpp>
#include <shng/call_site_hook.hpp>
#include <shng/config.hpp>
#include <shng/context.hpp>
#include <shng/easy.hpp>
#include <shng/error.hpp>
#include <shng/heap.hpp>
#include <shng/inline_hook.hpp>
#include <shng/mid_hook.hpp>
#include <shng/options.hpp>
#include <shng/os.hpp>
#include <shng/pointer_hook.hpp>
#include <shng/policy/alloc.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/memory.hpp>
#include <shng/policy/observer.hpp>
#include <shng/policy/patch.hpp>
#include <shng/policy/threads.hpp>
#include <shng/vmt_hook.hpp>

#if defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD)
#    include <shng/got_hook.hpp>
#endif

#ifdef SHNG_OS_WINDOWS
#    include <shng/eat_hook.hpp>
#    include <shng/iat_hook.hpp>
#endif
