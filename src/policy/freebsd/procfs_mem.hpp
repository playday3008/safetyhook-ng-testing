#pragma once

#include <expected>

#include <safetyhook-ng/error.hpp>

#include "policy/posix/mem_fd.hpp"

namespace shng::detail::procfs_mem {
    /// Test seam. While one is alive, memory::freebsd_procfs_mem opens `path` in place of
    /// `/proc/curproc/mem`, through a descriptor cache of its own, so the process-wide
    /// descriptor is neither used nor replaced. At most one exists at a time, and no write runs
    /// on another thread while it is created or destroyed. A descriptor it opens stays open.
    class path_override {
      public:
        explicit path_override(const char *path);
        path_override(const path_override &)                     = delete;
        auto operator=(const path_override &) -> path_override & = delete;
        path_override(path_override &&)                          = delete;
        auto operator=(path_override &&) -> path_override &      = delete;
        ~path_override();

        /// The live override, or nullptr.
        static auto active() -> path_override *;

        /// The descriptor on the overriding path, as mem_fd::cache::get.
        auto get() -> std::expected<int, error>;

      private:
        const char   *path_;
        mem_fd::cache cache_;
    };
} // namespace shng::detail::procfs_mem
