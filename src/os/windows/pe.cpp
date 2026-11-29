#include "os/windows/pe.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <bit>
#include <expected>
#include <intrin.h>
#include <string_view>

#include <windows.h>

#include <safetyhook-ng/detail/slot.hpp>
#include <safetyhook-ng/eat_hook.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/iat_hook.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/alloc.hpp>

#include "arch/x86/jumps.hpp"

namespace shng::detail::pe {
    namespace {
#ifdef SHNG_ARCH_X64
        constexpr WORD k_machine = IMAGE_FILE_MACHINE_AMD64;
#else
        constexpr WORD k_machine = IMAGE_FILE_MACHINE_I386;
#endif

        /// True if [address, address + length) is mapped and readable, caching the last region.
        auto readable(image &img, std::uintptr_t address, std::size_t length) -> bool {
            const std::uintptr_t end = address + length;
            while (address < end) {
                if (address < img.readable_lo || address >= img.readable_hi) {
                    const auto r = os::query(address);
                    if (!r || r->free || !os::has(r->prot, os::access::read)) {
                        return false;
                    }
                    img.readable_lo = r->base;
                    img.readable_hi = r->base + r->size;
                }
                address = img.readable_hi;
            }
            return true;
        }
    } // namespace

    auto open(std::uintptr_t base) -> std::expected<image, error> {
        if (base == 0) {
            return make_error(errc::invalid_argument);
        }
        image img {.base = base};
        // Until SizeOfImage is known, the headers are bounded only by what is readable.
        if (!readable(img, base, sizeof(IMAGE_DOS_HEADER))) {
            return make_error(errc::invalid_argument, base);
        }
        IMAGE_DOS_HEADER dos;
        std::memcpy(&dos, reinterpret_cast<const void *>(base), sizeof(dos));
        if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 0) {
            return make_error(errc::invalid_argument, base);
        }
        const std::uintptr_t nt_address = base + static_cast<std::uintptr_t>(dos.e_lfanew);
        if (nt_address < base || !readable(img, nt_address, sizeof(IMAGE_NT_HEADERS))) {
            return make_error(errc::invalid_argument, base);
        }
        IMAGE_NT_HEADERS nt;
        std::memcpy(&nt, reinterpret_cast<const void *>(nt_address), sizeof(nt));
        const auto &opt = nt.OptionalHeader;
        if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != k_machine ||
            opt.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC || opt.SizeOfImage == 0 ||
            static_cast<std::uint64_t>(dos.e_lfanew) + sizeof(nt) > opt.SizeOfImage ||
            opt.SizeOfImage - 1 > ~std::uintptr_t {0} - base) {
            return make_error(errc::invalid_argument, base);
        }
        img.size      = opt.SizeOfImage;
        img.dir_count = std::min<std::uint32_t>(opt.NumberOfRvaAndSizes, img.dirs.size());
        for (std::uint32_t i = 0; i < img.dir_count; ++i) {
            // NOLINTBEGIN(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
            img.dirs[i] = {.rva  = opt.DataDirectory[i].VirtualAddress,
                           .size = opt.DataDirectory[i].Size};
            // NOLINTEND(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        }
        return img;
    }

    auto data_directory(const image &img, std::size_t index) -> std::expected<directory, error> {
        if (index >= img.dir_count) {
            return make_error(errc::invalid_argument, img.base);
        }
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-constant-array-index,cppcoreguidelines-pro-bounds-avoid-unchecked-container-access)
        const directory d = img.dirs[index];
        if (d.rva == 0 || d.size == 0 || static_cast<std::uint64_t>(d.rva) + d.size > img.size) {
            return make_error(errc::invalid_argument, img.base);
        }
        return d;
    }

    auto at(image &img, std::uint64_t rva, std::size_t length)
        -> std::expected<std::uintptr_t, error> {
        if (length == 0 || rva >= img.size || length > img.size - rva) {
            return make_error(errc::invalid_argument, img.base);
        }
        const std::uintptr_t address = img.base + static_cast<std::uintptr_t>(rva);
        if (!readable(img, address, length)) {
            return make_error(errc::invalid_argument, address);
        }
        return address;
    }

    auto string_at(image &img, std::uint64_t rva) -> std::expected<std::string_view, error> {
        const auto start = at(img, rva, 1);
        if (!start) {
            return std::unexpected {start.error()};
        }
        for (std::uint64_t i = rva; i < img.size; ++i) {
            const std::uintptr_t address = img.base + static_cast<std::uintptr_t>(i);
            if (!readable(img, address, 1)) {
                break;
            }
            if (*reinterpret_cast<const char *>(address) == '\0') {
                return std::string_view {reinterpret_cast<const char *>(*start),
                                         static_cast<std::size_t>(i - rva)};
            }
        }
        return make_error(errc::invalid_argument, *start);
    }
} // namespace shng::detail::pe

namespace shng::pe {
    namespace {
        namespace dpe = detail::pe;

        constexpr std::uintptr_t k_ordinal_flag = std::uintptr_t {1}
                                                  << ((sizeof(std::uintptr_t) * 8) - 1);

        auto iequals(std::string_view a, std::string_view b) -> bool {
            auto lower = [](char c) -> char {
                return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
            };
            return a.size() == b.size() &&
                   std::equal(a.begin(), a.end(), b.begin(), [&](char x, char y) -> bool {
                       return lower(x) == lower(y);
                   });
        }

        /// Scans one descriptor's lookup entries and returns the IAT slot of the first entry
        /// `match` accepts, or nullptr if none does.
        template<class Match>
        auto find_in_descriptor(dpe::image &img, const IMAGE_IMPORT_DESCRIPTOR &desc, Match &match)
            -> std::expected<void **, error> {
            for (std::uint64_t i = 0;; ++i) {
                const std::uint64_t offset = i * sizeof(std::uintptr_t);
                const auto entry = dpe::read<std::uintptr_t>(img, desc.OriginalFirstThunk + offset);
                if (!entry) {
                    return std::unexpected {entry.error()};
                }
                if (*entry == 0) {
                    return nullptr;
                }
                const auto matched = match(img, *entry);
                if (!matched) {
                    return std::unexpected {matched.error()};
                }
                if (*matched) {
                    const auto slot =
                        dpe::at(img, desc.FirstThunk + offset, sizeof(std::uintptr_t));
                    if (!slot) {
                        return std::unexpected {slot.error()};
                    }
                    return reinterpret_cast<void **>(*slot);
                }
            }
        }

        /// Walks every import descriptor for `dll` and returns the IAT slot of the first lookup
        /// entry `match` accepts. `match` returns an error for an entry it cannot read.
        template<class Match>
        auto find_slot(std::uintptr_t module, std::string_view dll, Match match)
            -> std::expected<void **, error> {
            auto img = dpe::open(module);
            if (!img) {
                return std::unexpected {img.error()};
            }
            const auto dir = dpe::data_directory(*img, IMAGE_DIRECTORY_ENTRY_IMPORT);
            if (!dir) {
                return std::unexpected {dir.error()};
            }
            // The descriptor array ends with a zeroed entry; the directory size is not trusted
            // to cover it, but SizeOfImage bounds the walk.
            for (std::uint64_t d = dir->rva;; d += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
                const auto desc = dpe::read<IMAGE_IMPORT_DESCRIPTOR>(*img, d);
                if (!desc) {
                    return std::unexpected {desc.error()};
                }
                if (desc->Name == 0 && desc->FirstThunk == 0) {
                    return make_error(errc::invalid_argument, module);
                }
                const auto name = dpe::string_at(*img, desc->Name);
                if (!name) {
                    return std::unexpected {name.error()};
                }
                // Without OriginalFirstThunk the only thunk array has been overwritten with
                // resolved addresses, so there is nothing left to match against.
                if (!iequals(*name, dll) || desc->OriginalFirstThunk == 0) {
                    continue;
                }
                const auto slot = find_in_descriptor(*img, *desc, match);
                if (!slot || *slot != nullptr) {
                    return slot;
                }
            }
        }
    } // namespace

    auto module_base(const char *module_name) -> std::expected<std::uintptr_t, error> {
        HMODULE handle = GetModuleHandleA(module_name);
        if (handle == nullptr) {
            return make_error(errc::invalid_argument, 0, GetLastError());
        }
        return reinterpret_cast<std::uintptr_t>(handle);
    }

    auto find_import(std::uintptr_t module, std::string_view dll, std::string_view symbol)
        -> std::expected<void **, error> {
        if (symbol.empty()) {
            return make_error(errc::invalid_argument, module);
        }
        return find_slot(
            module,
            dll,
            [symbol](dpe::image &img, std::uintptr_t entry) -> std::expected<bool, error> {
                if ((entry & k_ordinal_flag) != 0) {
                    return false;
                }
                // IMAGE_IMPORT_BY_NAME: a 2-byte hint, then the name.
                const auto name = dpe::string_at(img, static_cast<std::uint64_t>(entry) + 2);
                if (!name) {
                    return std::unexpected {name.error()};
                }
                return *name == symbol;
            });
    }

    auto find_import(std::uintptr_t module, std::string_view dll, std::uint16_t ordinal)
        -> std::expected<void **, error> {
        return find_slot(module,
                         dll,
                         [ordinal](dpe::image & /*img*/,
                                   std::uintptr_t entry) -> std::expected<bool, error> {
                             return (entry & k_ordinal_flag) != 0 && (entry & 0xFFFFU) == ordinal;
                         });
    }

    auto find_export_rva(std::uintptr_t module, std::string_view symbol)
        -> std::expected<std::uint32_t *, error> {
        if (symbol.empty()) {
            return make_error(errc::invalid_argument, module);
        }
        auto img = dpe::open(module);
        if (!img) {
            return std::unexpected {img.error()};
        }
        const auto dir = dpe::data_directory(*img, IMAGE_DIRECTORY_ENTRY_EXPORT);
        if (!dir) {
            return std::unexpected {dir.error()};
        }
        const auto exports = dpe::read<IMAGE_EXPORT_DIRECTORY>(*img, dir->rva);
        if (!exports) {
            return std::unexpected {exports.error()};
        }
        for (std::uint64_t i = 0; i < exports->NumberOfNames; ++i) {
            const auto name_rva = dpe::read<std::uint32_t>(*img, exports->AddressOfNames + (i * 4));
            if (!name_rva) {
                return std::unexpected {name_rva.error()};
            }
            const auto name = dpe::string_at(*img, *name_rva);
            if (!name) {
                return std::unexpected {name.error()};
            }
            if (*name != symbol) {
                continue;
            }
            const auto index =
                dpe::read<std::uint16_t>(*img, exports->AddressOfNameOrdinals + (i * 2));
            if (!index) {
                return std::unexpected {index.error()};
            }
            if (*index >= exports->NumberOfFunctions) {
                return make_error(errc::invalid_argument, module);
            }
            const std::uint64_t entry_rva =
                exports->AddressOfFunctions + (static_cast<std::uint64_t>(*index) * 4);
            const auto rva = dpe::read<std::uint32_t>(*img, entry_rva);
            if (!rva) {
                return std::unexpected {rva.error()};
            }
            const std::uintptr_t entry = module + static_cast<std::uintptr_t>(entry_rva);
            // An RVA inside the export directory names a forwarder string, not code.
            if (*rva == 0 || (*rva >= dir->rva && *rva < dir->rva + dir->size)) {
                return make_error(errc::invalid_argument, entry);
            }
            return reinterpret_cast<std::uint32_t *>(entry);
        }
        return make_error(errc::invalid_argument, module);
    }
} // namespace shng::pe

namespace shng::detail {
    namespace {
        /// The region holding `entry`, if both its first and last byte are mapped and readable.
        auto entry_region(std::uintptr_t entry) -> std::expected<os::region, error> {
            const auto first = os::query(entry);
            if (!first) {
                return std::unexpected {first.error()};
            }
            const auto last = os::query(entry + sizeof(std::uint32_t) - 1);
            if (!last) {
                return std::unexpected {last.error()};
            }
            if (first->free || last->free || !os::has(first->prot, os::access::read) ||
                !os::has(last->prot, os::access::read)) {
                return make_error(errc::invalid_argument, entry);
            }
            return *first;
        }
    } // namespace

    auto export_entry_load(std::uintptr_t entry) -> std::expected<std::uint32_t, error> {
        if (entry % alignof(std::uint32_t) == 0) {
            const auto word = slot_load(entry, sizeof(std::uint32_t));
            if (!word) {
                return std::unexpected {word.error()};
            }
            return static_cast<std::uint32_t>(*word);
        }
        if (entry == 0) {
            return make_error(errc::invalid_argument);
        }
        if (const auto region = entry_region(entry); !region) {
            return std::unexpected {region.error()};
        }
        // A locked read would need write access, so this is a plain copy; x86 makes it atomic
        // unless the entry straddles a cache line.
        std::uint32_t value = 0;
        std::memcpy(&value, reinterpret_cast<const void *>(entry), sizeof(value));
        return value;
    }

    auto export_entry_cas(std::uintptr_t entry,
                          std::uint32_t  expected,
                          std::uint32_t  desired,
                          const slot_io &io) -> std::expected<bool, error> {
        if (entry % alignof(std::uint32_t) == 0) {
            return slot_cas32(entry, expected, desired, io);
        }
        if (entry == 0) {
            return make_error(errc::invalid_argument);
        }
        const auto region = entry_region(entry);
        if (!region) {
            return std::unexpected {region.error()};
        }
        const auto token = io.protect(entry,
                                      sizeof(std::uint32_t),
                                      region->prot | os::access::read | os::access::write);
        if (!token) {
            return std::unexpected {token.error()};
        }
        const LONG previous = _InterlockedCompareExchange(reinterpret_cast<volatile LONG *>(entry),
                                                          static_cast<LONG>(desired),
                                                          static_cast<LONG>(expected));
        io.restore(*token);
        return std::bit_cast<std::uint32_t>(previous) == expected;
    }

    auto plan_export_thunk(std::uintptr_t           module,
                           const alloc::allocation &thunk,
                           std::uintptr_t destination) -> std::expected<export_thunk, error> {
        if (module == 0 || destination == 0) {
            return make_error(errc::invalid_argument, module);
        }
        export_thunk out;
#ifdef SHNG_ARCH_X64
        if (thunk.exec <= module || thunk.exec - module > 0xFFFF'FFFFU - x86::k_abs_size) {
            return make_error(errc::ip_relative_out_of_range, thunk.exec);
        }
        if (thunk.size < x86::k_abs_size) {
            return make_error(errc::not_enough_space, thunk.exec);
        }
        const auto jump = x86::encode_jmp_abs(destination);
#else
        if (thunk.exec == module) {
            return make_error(errc::ip_relative_out_of_range, thunk.exec);
        }
        if (thunk.size < x86::k_rel32_size) {
            return make_error(errc::not_enough_space, thunk.exec);
        }
        const auto encoded = x86::encode_jmp_rel32(thunk.exec, destination);
        if (!encoded) {
            return std::unexpected {encoded.error()};
        }
        const auto &jump = *encoded;
#endif
        std::ranges::copy(jump, out.bytes.begin());
        out.size = jump.size();
        out.rva  = static_cast<std::uint32_t>(thunk.exec - module);
        return out;
    }
} // namespace shng::detail
