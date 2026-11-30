#include "os/freebsd/vmmap.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <array>
#include <expected>
#include <sys/types.h>
// sys/types.h first: the headers below need its types.
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <unistd.h>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

#include "os/posix/pid.hpp"
#include "os/posix/regions.hpp"

namespace shng::detail::vmmap {
    namespace {
        /// Reads of the listing before the walk gives up, the buffer doubling after each.
        constexpr unsigned k_max_reads = 4;

        /// Room for mappings added between the probe and the read, the scratch buffer among
        /// them.
        constexpr std::size_t k_slack = std::size_t {16} << 10;

        /// The fixed part of a record; the kernel packs each one to its path's length, so only
        /// this much is common to all.
        constexpr std::size_t k_header = offsetof(kinfo_vmentry, kve_path);

        auto errno_code() -> std::uint32_t {
            return static_cast<std::uint32_t>(errno);
        }

        auto to_access(int kve_protection) -> os::access {
            os::access a {};
            if ((kve_protection & KVME_PROT_READ) != 0) {
                a = a | os::access::read;
            }
            if ((kve_protection & KVME_PROT_WRITE) != 0) {
                a = a | os::access::write;
            }
            if ((kve_protection & KVME_PROT_EXEC) != 0) {
                a = a | os::access::execute;
            }
            return a;
        }

        /// Calls `fn` for each record in the first `len` bytes of `buf`, the `size`-byte scratch
        /// buffer the listing was read into, until it returns false. Stops at a record too short
        /// for its header or running past `len`.
        ///
        /// The buffer itself is left out: the kernel may place it in a range the caller just
        /// unmapped, and a caller asking about that range must see it free. Its entry may have been
        /// merged with an anonymous neighbour of the same protection, so the parts of that entry
        /// outside the buffer are still reported.
        void walk_records(const std::byte    *buf,
                          std::size_t         len,
                          std::size_t         size,
                          regions::mapping_fn fn) {
            const auto skip_base = reinterpret_cast<std::uintptr_t>(buf);
            const auto skip_end  = skip_base + size;
            for (std::size_t off = 0; len - off >= k_header;) {
                // The kernel aligns each record to 8 bytes and the buffer is page-aligned.
                // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,cppcoreguidelines-pro-bounds-pointer-arithmetic)
                const auto *e   = reinterpret_cast<const kinfo_vmentry *>(buf + off);
                const auto  rec = static_cast<std::size_t>(e->kve_structsize);
                if (rec < k_header || rec > len - off) {
                    return;
                }
                const regions::mapping m {
                    .base = static_cast<std::uintptr_t>(e->kve_start),
                    .end  = static_cast<std::uintptr_t>(e->kve_end),
                    .prot = to_access(e->kve_protection),
                };
                if (m.base < skip_end && skip_base < m.end) {
                    if (m.base < skip_base &&
                        !fn({.base = m.base, .end = skip_base, .prot = m.prot})) {
                        return;
                    }
                    if (skip_end < m.end && !fn({.base = skip_end, .end = m.end, .prot = m.prot})) {
                        return;
                    }
                } else if (!fn(m)) {
                    return;
                }
                off += rec;
            }
        }
    } // namespace

    auto for_each_mapping(regions::mapping_fn fn, function_ref<void()> after_probe, unsigned &reads)
        -> std::expected<void, error> {
        const std::array<int, 4> mib {CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, posix::self_pid()};
        const auto               namelen = static_cast<u_int>(mib.size());
        std::size_t              probe   = 0;
        if (::sysctl(mib.data(), namelen, nullptr, &probe, nullptr, 0) != 0) {
            return make_error(errc::failed_to_query, 0, errno_code());
        }
        // Not os::info(): on RV64 its first call walks the mappings to find max_address.
        const auto page = static_cast<std::size_t>(::getpagesize());
        auto       size = ((probe * 4 / 3) + k_slack + page - 1) & ~(page - 1);
        after_probe();

        for (unsigned attempt = 0; attempt < k_max_reads; ++attempt, size *= 2) {
            void *buf =
                ::mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (buf == MAP_FAILED) {
                return make_error(errc::failed_to_query, 0, errno_code());
            }
            std::size_t len = size;
            ++reads;
            const int rc  = ::sysctl(mib.data(), namelen, buf, &len, nullptr, 0);
            const int err = rc == 0 ? 0 : errno;
            if (rc == 0) {
                walk_records(static_cast<const std::byte *>(buf), len, size, fn);
            }
            ::munmap(buf, size);
            if (err == 0) {
                return {};
            }
            if (err != ENOMEM) {
                return make_error(errc::failed_to_query, 0, static_cast<std::uint32_t>(err));
            }
        }
        return make_error(errc::failed_to_query, 0, ENOMEM);
    }
} // namespace shng::detail::vmmap

namespace shng::detail::regions {
    auto for_each_mapping(mapping_fn fn) -> std::expected<void, error> {
        unsigned reads = 0;
        return vmmap::for_each_mapping(fn, []() -> void {}, reads);
    }
} // namespace shng::detail::regions
