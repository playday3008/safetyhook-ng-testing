#include "os/posix/maps.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <expected>
#include <fcntl.h>
#include <unistd.h>
#include <utility>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/os.hpp>

namespace shng::detail::maps {
    namespace {
        struct mapping {
            std::uintptr_t start {};
            std::uintptr_t end {};
            os::access     prot {};
        };

        auto hex_digit(char c) -> std::uintptr_t {
            const auto u = static_cast<unsigned char>(c);
            if (u <= '9') {
                return std::uintptr_t {u} - '0';
            }
            return std::uintptr_t {static_cast<unsigned char>(u | 0x20U)} - 'a' + 10;
        }

        /// Feeds every byte of `fd` to `step(char)` until it returns false, then closes `fd`.
        /// Reads through a fixed stack buffer, so a line of any length fits.
        template<class Step>
        auto stream(int fd, const Step &step) -> std::expected<void, error> {
            std::array<char, 4096> buf {};
            for (;;) {
                const ssize_t n = ::read(fd, buf.data(), buf.size());
                if (n < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    const auto code = static_cast<std::uint32_t>(errno);
                    ::close(fd);
                    return make_error(errc::failed_to_query, 0, code);
                }
                if (n == 0) {
                    break;
                }
                for (std::size_t i = 0; std::cmp_less(i, n); ++i) {
                    // Index bounded by the loop or capacity guard.
                    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                    if (!step(buf[i])) {
                        ::close(fd);
                        return {};
                    }
                }
            }
            ::close(fd);
            return {};
        }

        /// Calls `fn(const mapping &)` for each line of the maps file `fd` until it returns
        /// false, and returns how many lines it was called for. Closes `fd`.
        template<class Fn>
        // One byte-wise state machine; the states share the field cursor.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto scan_maps(int fd, const Fn &fn) -> std::expected<std::size_t, error> {
            enum class field : std::uint8_t { start, end, perms, rest };

            std::size_t lines = 0;
            field       at    = field::start;
            std::size_t perm  = 0;
            mapping     cur {};
            auto        r = stream(fd, [&](char c) -> bool {
                switch (at) {
                    case field::start:
                        if (c == '-') {
                            at = field::end;
                        } else {
                            cur.start = (cur.start << 4) | hex_digit(c);
                        }
                        break;
                    case field::end:
                        if (c == ' ') {
                            at   = field::perms;
                            perm = 0;
                        } else {
                            cur.end = (cur.end << 4) | hex_digit(c);
                        }
                        break;
                    case field::perms:
                        if (perm == 0 && c == 'r') {
                            cur.prot = cur.prot | os::access::read;
                        } else if (perm == 1 && c == 'w') {
                            cur.prot = cur.prot | os::access::write;
                        } else if (perm == 2 && c == 'x') {
                            cur.prot = cur.prot | os::access::execute;
                        }
                        if (++perm == 3) {
                            at = field::rest;
                        }
                        break;
                    case field::rest:
                        if (c == '\n') {
                            ++lines;
                            if (!fn(cur)) {
                                return false;
                            }
                            cur = {};
                            at  = field::start;
                        }
                        break;
                }
                return true;
            });
            if (!r) {
                return std::unexpected {r.error()};
            }
            return lines;
        }

        /// Runs `scan(fd)` on from.self, or on from.thread as maps::sources describes. Returns
        /// 0 once a file was scanned, or the errno of the last failed open if none could be
        /// opened.
        template<class Scan>
        auto scan_sources(const sources &from, const Scan &scan) -> std::expected<int, error> {
            int  open_error = 0;
            bool scanned    = false;
            for (const char *path : {from.self, from.thread}) {
                if (path == nullptr) {
                    break;
                }
                const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
                if (fd < 0) {
                    open_error = errno;
                    continue;
                }
                const auto n = scan(fd);
                if (!n) {
                    return std::unexpected {n.error()};
                }
                if (*n != 0) {
                    return 0;
                }
                scanned = true;
            }
            return scanned ? 0 : open_error;
        }

        /// Calls `fn(const mapping &)` for each mapping of the process until it returns false.
        template<class Fn>
        auto for_each_mapping(const sources &from, const Fn &fn) -> std::expected<void, error> {
            const auto r = scan_sources(from, [&](int fd) -> std::expected<std::size_t, error> {
                return scan_maps(fd, fn);
            });
            if (!r) {
                return std::unexpected {r.error()};
            }
            if (*r != 0) {
                return make_error(errc::failed_to_query, 0, static_cast<std::uint32_t>(*r));
            }
            return {};
        }
    } // namespace

    auto find(std::uintptr_t address, const sources &from) -> std::expected<os::region, error> {
        enum class state : std::uint8_t { before, inside, done };

        // The run of touching, equally protected mappings that ends at the last line seen.
        mapping        run {};
        bool           have_run = false;
        std::uintptr_t gap_base = 0;
        state          st       = state::before;
        os::region     out {};

        auto touches = [&](const mapping &m) -> bool {
            return have_run && run.end == m.start && run.prot == m.prot;
        };

        auto r = for_each_mapping(from, [&](const mapping &m) -> bool {
            if (st == state::inside) {
                if (m.start == out.base + out.size && m.prot == out.prot) {
                    out.size = m.end - out.base;
                    return true;
                }
                st = state::done;
                return false;
            }
            if (m.end <= address) {
                if (touches(m)) {
                    run.end = m.end;
                } else {
                    run      = m;
                    have_run = true;
                }
                gap_base = m.end;
                return true;
            }
            if (m.start > address) {
                out = {.base = gap_base, .size = m.start - gap_base, .prot = {}, .free = true};
                st  = state::done;
                return false;
            }
            const auto base = touches(m) ? run.start : m.start;
            out             = {.base = base, .size = m.end - base, .prot = m.prot, .free = false};
            st              = state::inside;
            return true;
        });
        if (!r) {
            return std::unexpected(r.error());
        }
        if (st == state::before) {
            // Past the last mapping: the gap runs to the top of the address space, and unsigned
            // wraparound gives its size.
            out = {.base = gap_base,
                   .size = std::uintptr_t {0} - gap_base,
                   .prot = {},
                   .free = true};
        }
        return out;
    }

    auto highest_end() -> std::expected<std::uintptr_t, error> {
        std::uintptr_t end = 0;
        auto           r   = for_each_mapping(k_maps, [&](const mapping &m) -> bool {
            end = std::max(end, m.end);
            return true;
        });
        if (!r) {
            return std::unexpected(r.error());
        }
        return end;
    }
} // namespace shng::detail::maps
