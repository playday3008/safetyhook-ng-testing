#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <algorithm>
#include <atomic>

#ifdef _WIN32
#    include <malloc.h>
#endif

#include <capstone/capstone.h>

#include <safetyhook-ng/heap.hpp>

#include "engine/heap_internal.hpp"

namespace shng {
    namespace {
        auto default_allocate(std::size_t size, std::size_t alignment) noexcept -> void * {
#ifdef _WIN32
            return _aligned_malloc(size, alignment);
#else
            alignment = std::max(alignment, alignof(void *));
            // aligned_alloc requires size to be a multiple of alignment.
            size = (size + alignment - 1) / alignment * alignment;
            if (size == 0) {
                size = alignment;
            }
            // NOLINTNEXTLINE(cppcoreguidelines-owning-memory): this is the heap's allocator.
            return std::aligned_alloc(alignment, size);
#endif
        }

        auto default_deallocate(void *ptr, std::size_t /*size*/, std::size_t /*alignment*/) noexcept
            -> void {
#ifdef _WIN32
            _aligned_free(ptr);
#else
            // NOLINTNEXTLINE(cppcoreguidelines-owning-memory,cppcoreguidelines-no-malloc)
            std::free(ptr);
#endif
        }

        constinit heap g_default {.allocate = &default_allocate, .deallocate = &default_deallocate};
        constinit heap g_user {};
        constinit std::atomic<const heap *> g_heap {&g_default};
        constinit std::atomic<bool>         g_in_use {false};
        constinit std::atomic<bool>         g_set_called {false};

        // Capstone's free and realloc carry no size, so every block records its own.
        constexpr std::size_t capstone_align  = alignof(std::max_align_t);
        constexpr std::size_t capstone_header = capstone_align;
        static_assert(capstone_header >= sizeof(std::size_t));

        auto capstone_malloc(std::size_t size) -> void * {
            const auto       &h     = *g_heap.load(std::memory_order_acquire);
            const std::size_t total = size + capstone_header;
            if (total < size) {
                return nullptr;
            }
            auto *base = static_cast<std::byte *>(h.allocate(total, capstone_align));
            if (base == nullptr) {
                return nullptr;
            }
            std::memcpy(base, &size, sizeof(size));
            return base + capstone_header;
        }

        auto capstone_free(void *ptr) -> void {
            if (ptr == nullptr) {
                return;
            }
            auto       *base = static_cast<std::byte *>(ptr) - capstone_header;
            std::size_t size {};
            std::memcpy(&size, base, sizeof(size));
            g_heap.load(std::memory_order_acquire)
                ->deallocate(base, size + capstone_header, capstone_align);
        }

        auto capstone_calloc(std::size_t count, std::size_t size) -> void * {
            if (size != 0 && count > SIZE_MAX / size) {
                return nullptr;
            }
            const std::size_t bytes = count * size;
            void             *p     = capstone_malloc(bytes);
            if (p != nullptr) {
                std::memset(p, 0, bytes);
            }
            return p;
        }

        auto capstone_realloc(void *ptr, std::size_t size) -> void * {
            if (ptr == nullptr) {
                return capstone_malloc(size);
            }
            std::size_t old {};
            std::memcpy(&old, static_cast<std::byte *>(ptr) - capstone_header, sizeof(old));
            void *p = capstone_malloc(size);
            if (p == nullptr) {
                return nullptr;
            }
            std::memcpy(p, ptr, old < size ? old : size);
            capstone_free(ptr);
            return p;
        }

        auto capstone_vsnprintf(char *str, std::size_t size, const char *fmt, va_list ap) -> int {
            return std::vsnprintf(str, size, fmt, ap);
        }
    } // namespace

    namespace detail {
        auto mark_heap_in_use() -> void {
            g_in_use.store(true, std::memory_order_release);
        }
    } // namespace detail

    auto set_heap(const heap &h) -> std::expected<void, error> {
        if (h.allocate == nullptr || h.deallocate == nullptr) {
            return make_error(errc::invalid_argument);
        }
        if (g_in_use.load(std::memory_order_acquire) || g_set_called.exchange(true)) {
            return make_error(errc::invalid_argument);
        }

        g_user = h;
        g_heap.store(&g_user, std::memory_order_release);

        cs_opt_mem mem {};
        mem.malloc    = &capstone_malloc;
        mem.calloc    = &capstone_calloc;
        mem.realloc   = &capstone_realloc;
        mem.free      = &capstone_free;
        mem.vsnprintf = &capstone_vsnprintf;
        if (const cs_err err = cs_option(0, CS_OPT_MEM, reinterpret_cast<std::uintptr_t>(&mem));
            err != CS_ERR_OK) {
            g_heap.store(&g_default, std::memory_order_release);
            g_set_called.store(false);
            return make_error(errc::invalid_argument, 0, static_cast<std::uint32_t>(err));
        }
        return {};
    }

    auto current_heap() -> const heap & {
        return *g_heap.load(std::memory_order_acquire);
    }
} // namespace shng
