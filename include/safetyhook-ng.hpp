#pragma once

#include <safetyhook-ng/batch.hpp>
#include <safetyhook-ng/breakpoint_hook.hpp>
#include <safetyhook-ng/call_site_hook.hpp>
#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/context.hpp>
#include <safetyhook-ng/easy.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/inline_hook.hpp>
#include <safetyhook-ng/mid_hook.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/pointer_hook.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/memory.hpp>
#include <safetyhook-ng/policy/observer.hpp>
#include <safetyhook-ng/policy/patch.hpp>
#include <safetyhook-ng/policy/threads.hpp>
#include <safetyhook-ng/vmt_hook.hpp>

#if defined(SHNG_OS_LINUX) || defined(SHNG_OS_FREEBSD)
#    include <safetyhook-ng/got_hook.hpp>
#endif

#ifdef SHNG_OS_WINDOWS
#    include <safetyhook-ng/eat_hook.hpp>
#    include <safetyhook-ng/iat_hook.hpp>
#endif
