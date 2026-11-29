#include <cstddef>
#include <cstdint>
#include <cstring>

#include <atomic>
#include <expected>
#include <memory>
#include <new>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/heap.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/vmt_hook.hpp>

#include "engine/heap_internal.hpp"

namespace shng::detail {
    namespace {
        auto block_bytes(std::size_t slots) -> std::size_t {
            return sizeof(vtable_block) + (slots * sizeof(void *));
        }

        auto slots_of(vtable_block *block) -> void ** {
            return reinterpret_cast<void **>(block + 1);
        }

        /// The last region os::query returned, reused while addresses stay inside it.
        class region_cache {
          public:
            /// The region containing `address`, or nullptr if it cannot be queried.
            auto at(std::uintptr_t address) -> const os::region * {
                if (!valid_ || address < r_.base || address - r_.base >= r_.size) {
                    auto q = os::query(address);
                    valid_ = q.has_value();
                    if (!valid_) {
                        return nullptr;
                    }
                    r_ = *q;
                }
                return &r_;
            }

            /// True if `address` lies in a mapped region with every bit of `prot`.
            auto has(std::uintptr_t address, os::access prot) -> bool {
                const os::region *r = at(address);
                return r != nullptr && !r->free && os::has(r->prot, prot);
            }

          private:
            os::region r_ {};
            bool       valid_ = false;
        };

        static_assert(alignof(vtable_block) >= alignof(void *));
        static_assert(sizeof(vtable_block) % alignof(void *) == 0);
    } // namespace

    auto copy_vtable(void *object) -> std::expected<vtable_block *, error> {
        const auto address = reinterpret_cast<std::uintptr_t>(object);
        if (object == nullptr || address % alignof(void *) != 0) {
            return make_error(errc::invalid_argument, address);
        }
        void **vptr = nullptr;
        std::memcpy(static_cast<void *>(&vptr), object, sizeof(vptr));
        const auto table = reinterpret_cast<std::uintptr_t>(vptr);
        if (vptr == nullptr || table % alignof(void *) != 0 ||
            table < k_vtable_prefix * sizeof(void *)) {
            return make_error(errc::invalid_argument, table);
        }

        // Table and code probes keep separate caches, so a typical vtable costs two queries.
        region_cache table_regions;
        region_cache code_regions;
        for (std::size_t i = 1; i <= k_vtable_prefix; ++i) {
            if (!table_regions.has(table - (i * sizeof(void *)), os::access::read)) {
                return make_error(errc::invalid_argument, table);
            }
        }
        std::size_t count = 0;
        while (count < k_vtable_max_entries) {
            const auto slot = table + (count * sizeof(void *));
            if (!table_regions.has(slot, os::access::read)) {
                break;
            }
            void *entry = nullptr;
            std::memcpy(static_cast<void *>(&entry),
                        static_cast<const void *>(vptr + count),
                        sizeof(entry));
            if (!code_regions.has(reinterpret_cast<std::uintptr_t>(entry), os::access::execute)) {
                break;
            }
            ++count;
        }
        if (count == 0) {
            return make_error(errc::invalid_argument, table);
        }

        const std::size_t slots = k_vtable_prefix + count;
        const std::size_t size  = block_bytes(slots);
        // Placement new writes through `mem`, which the check does not see.
        // NOLINTNEXTLINE(misc-const-correctness)
        void *mem = current_heap().allocate(size, alignof(vtable_block));
        if (mem == nullptr) {
            return make_error(errc::bad_allocation);
        }
        mark_heap_in_use();
        // NOLINTNEXTLINE(cppcoreguidelines-owning-memory): released through vtable_release.
        auto *block = ::new (mem)
            vtable_block {.refs = 1, .original = vptr, .prefix = k_vtable_prefix, .count = count};
        std::memcpy(static_cast<void *>(slots_of(block)),
                    static_cast<const void *>(vptr - k_vtable_prefix),
                    slots * sizeof(void *));
        return block;
    }

    void vtable_retain(vtable_block *block) {
        block->refs.fetch_add(1, std::memory_order_relaxed);
    }

    void vtable_release(vtable_block *block) {
        if (block->refs.fetch_sub(1, std::memory_order_acq_rel) != 1) {
            return;
        }
        const std::size_t size = block_bytes(block->prefix + block->count);
        std::destroy_at(block);
        current_heap().deallocate(block, size, alignof(vtable_block));
    }

    auto vtable_slot(vtable_block *block, std::size_t index) -> void ** {
        if (block == nullptr || index >= block->count) {
            return nullptr;
        }
        return slots_of(block) + block->prefix + index;
    }
} // namespace shng::detail
