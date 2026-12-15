#include "os/linux/maps.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>

#include <algorithm>
#include <array>
#include <expected>
#include <fcntl.h>
#include <unistd.h>
#include <utility>

#include <shng/error.hpp>
#include <shng/os.hpp>

#include "os/posix/regions.hpp"

namespace shng::detail::maps {
    namespace {
        auto hex_digit(char c) -> std::uintptr_t {
            const auto u = static_cast<unsigned char>(c);
            if (u <= '9') {
                return std::uintptr_t {u} - '0';
            }
            return std::uintptr_t {static_cast<unsigned char>(u | 0x20U)} - 'a' + 10;
        }

        auto is_hex_lower(char c) -> bool {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        }

        /// Feeds every byte of `fd` to `step(char)` until it returns false, then closes `fd`.
        /// Reads through a fixed stack buffer, so a line of any length fits.
        template<class Step>
        auto stream(int fd, Step &step) -> std::expected<void, error> {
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

        /// Calls `fn` for each line of the maps file `fd` until it returns false, and returns how
        /// many lines it was called for. Closes `fd`.
        // One byte-wise state machine; the states share the field cursor.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto scan_maps(int fd, regions::mapping_fn fn) -> std::expected<std::size_t, error> {
            enum class field : std::uint8_t { start, end, perms, rest };

            std::size_t lines = 0;
            auto step = [&, at = field::start, perm = std::size_t {0}, cur = regions::mapping {}](
                            char c) mutable -> bool {
                switch (at) {
                    case field::start:
                        if (c == '-') {
                            at = field::end;
                        } else {
                            cur.base = (cur.base << 4) | hex_digit(c);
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
            };
            const auto r = stream(fd, step);
            if (!r) {
                return std::unexpected {r.error()};
            }
            return lines;
        }

        struct smaps_entry {
            std::uintptr_t start {};
            std::uintptr_t end {};
            /// `s` in the permissions.
            bool shared {};
            /// `bt` in the VmFlags.
            bool guarded {};
            /// `io`, `pf` or `ht` in the VmFlags.
            bool special {};
        };

        constexpr auto token(char a, char b) -> std::uint32_t {
            return (std::uint32_t {static_cast<unsigned char>(a)} << 8) |
                   static_cast<unsigned char>(b);
        }

        /// Calls `fn(const smaps_entry &)` for each entry of the smaps file `fd` until it
        /// returns false, and returns how many entries it was called for. An entry is reported
        /// at its VmFlags line, the last one. Closes `fd`.
        template<class Fn>
        // One byte-wise state machine; the states share the token and key cursors.
        // NOLINTNEXTLINE(readability-function-cognitive-complexity)
        auto scan_smaps(int fd, const Fn &fn) -> std::expected<std::size_t, error> {
            enum class field : std::uint8_t { line, start, end, perms, key, flags, skip };
            constexpr std::array<char, 8> k_key {'V', 'm', 'F', 'l', 'a', 'g', 's', ':'};

            std::size_t entries = 0;
            // tok holds the last two characters of the current VmFlags token, tok_len its length;
            // key counts the characters matched of k_key, or of the permissions.
            // NOLINTNEXTLINE(readability-function-cognitive-complexity)
            auto step = [&,
                         at      = field::line,
                         cur     = smaps_entry {},
                         key     = std::size_t {0},
                         tok     = std::uint32_t {0},
                         tok_len = std::size_t {0}](char c) mutable -> bool {
                switch (at) {
                    case field::line:
                        // Entry headers start with the range in lower-case hex, field names
                        // with an upper-case letter.
                        if (is_hex_lower(c)) {
                            cur       = {};
                            cur.start = hex_digit(c);
                            at        = field::start;
                        } else if (c == 'V') {
                            key = 1;
                            at  = field::key;
                        } else if (c != '\n') {
                            at = field::skip;
                        }
                        break;
                    case field::start:
                        if (c == '-') {
                            at = field::end;
                        } else {
                            cur.start = (cur.start << 4) | hex_digit(c);
                        }
                        break;
                    case field::end:
                        if (c == ' ') {
                            at  = field::perms;
                            key = 0;
                        } else {
                            cur.end = (cur.end << 4) | hex_digit(c);
                        }
                        break;
                    case field::perms:
                        // rwxp or rwxs.
                        if (key == 3) {
                            cur.shared = c == 's';
                            at         = field::skip;
                        }
                        ++key;
                        break;
                    case field::key:
                        // Index bounded by the size check below.
                        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
                        if (c == k_key[key]) {
                            if (++key == k_key.size()) {
                                at          = field::flags;
                                tok_len     = 0;
                                cur.guarded = false;
                                cur.special = false;
                            }
                        } else {
                            at = c == '\n' ? field::line : field::skip;
                        }
                        break;
                    case field::flags:
                        if (c == ' ' || c == '\n') {
                            if (tok_len == 2) {
                                cur.guarded = cur.guarded || tok == token('b', 't');
                                cur.special = cur.special || tok == token('i', 'o') ||
                                              tok == token('p', 'f') || tok == token('h', 't');
                            }
                            tok_len = 0;
                            if (c == '\n') {
                                ++entries;
                                if (!fn(cur)) {
                                    return false;
                                }
                                at = field::line;
                            }
                        } else if (tok_len < 3) {
                            tok = ((tok << 8) | static_cast<unsigned char>(c)) & 0xFFFFU;
                            ++tok_len;
                        }
                        break;
                    case field::skip:
                        if (c == '\n') {
                            at = field::line;
                        }
                        break;
                }
                return true;
            };
            const auto r = stream(fd, step);
            if (!r) {
                return std::unexpected {r.error()};
            }
            return entries;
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
    } // namespace

    auto for_each_mapping(const sources &from, regions::mapping_fn fn)
        -> std::expected<void, error> {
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

    auto find(std::uintptr_t address, const sources &from) -> std::expected<os::region, error> {
        return regions::find(address, [&](regions::mapping_fn fn) -> std::expected<void, error> {
            return for_each_mapping(from, fn);
        });
    }

    auto bti_guard(std::uintptr_t address, const sources &from) -> std::expected<guard_run, error> {
        guard_run  out {.guarded = false, .end = ~std::uintptr_t {0}};
        bool       inside = false;
        const auto r      = scan_sources(from, [&](int fd) -> std::expected<std::size_t, error> {
            return scan_smaps(fd, [&](const smaps_entry &m) -> bool {
                if (inside) {
                    if (m.start != out.end || m.guarded != out.guarded) {
                        return false;
                    }
                    out.end = m.end;
                    return true;
                }
                if (m.end <= address) {
                    return true;
                }
                if (m.start > address) {
                    return false;
                }
                out    = {.guarded = m.guarded, .end = m.end};
                inside = true;
                return true;
            });
        });
        if (!r) {
            return std::unexpected {r.error()};
        }
        return out;
    }

    auto private_memory(std::uintptr_t address, const sources &from) -> std::expected<bool, error> {
        bool       out = false;
        const auto r   = scan_sources(from, [&](int fd) -> std::expected<std::size_t, error> {
            return scan_smaps(fd, [&](const smaps_entry &m) -> bool {
                if (m.end <= address) {
                    return true;
                }
                out = m.start <= address && !m.shared && !m.special;
                return false;
            });
        });
        if (!r) {
            return std::unexpected {r.error()};
        }
        if (*r != 0) {
            return make_error(errc::failed_to_query, 0, static_cast<std::uint32_t>(*r));
        }
        return out;
    }
} // namespace shng::detail::maps

namespace shng::detail::regions {
    auto for_each_mapping(mapping_fn fn) -> std::expected<void, error> {
        return maps::for_each_mapping(maps::k_maps, fn);
    }
} // namespace shng::detail::regions
