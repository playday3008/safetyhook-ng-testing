#pragma once

#include <cstddef>

#include <atomic>

#include <safetyhook-ng/heap.hpp>

namespace shng::test {
    /// Forwards to the heap that was current at first use and counts calls.
    struct counting_heap {
        static inline std::atomic<std::size_t> allocations {0};
        static inline std::atomic<std::size_t> deallocations {0};

        static auto base() -> const heap & {
            static const heap saved = current_heap();
            return saved;
        }

        static auto allocate(std::size_t size, std::size_t alignment) noexcept -> void * {
            allocations.fetch_add(1);
            return base().allocate(size, alignment);
        }

        static auto deallocate(void *ptr, std::size_t size, std::size_t alignment) noexcept
            -> void {
            deallocations.fetch_add(1);
            base().deallocate(ptr, size, alignment);
        }

        static auto make() -> heap {
            (void)base();
            return heap {&allocate, &deallocate};
        }
    };
} // namespace shng::test
