#pragma once

namespace shng::detail {
    /// Records that the library has used the heap, after which set_heap is rejected.
    auto mark_heap_in_use() -> void;
} // namespace shng::detail
