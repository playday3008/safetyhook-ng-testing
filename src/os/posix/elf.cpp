#include "os/posix/elf.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <dlfcn.h>
#include <elf.h>
#include <expected>
#include <link.h>
#include <span>
#include <string_view>

#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/got_hook.hpp>
#include <safetyhook-ng/os.hpp>

namespace shng::detail::elf {
    namespace {
        struct find_request {
            std::uintptr_t address;
            std::uintptr_t page_mask;
            module_view   *out;
            bool           found;
            /// Entries seen so far; the first one is the main executable.
            std::size_t index;
        };

        /// Fills `out` from one dl_iterate_phdr entry; false if it has no PT_LOAD segment.
        auto describe(const dl_phdr_info &info, std::uintptr_t page_mask, module_view &out)
            -> bool {
            out = module_view {.bias = info.dlpi_addr, .name = info.dlpi_name};
            const std::span phdrs {info.dlpi_phdr, info.dlpi_phnum};
            for (const auto &ph : phdrs) {
                if (ph.p_type == PT_LOAD && out.segment_count < max_segments) {
                    const std::uintptr_t start = info.dlpi_addr + ph.p_vaddr;
                    out.segments.at(out.segment_count++) =
                        segment {.start = start & page_mask, .end = start + ph.p_memsz};
                } else if (ph.p_type == PT_DYNAMIC) {
                    out.dynamic      = info.dlpi_addr + ph.p_vaddr;
                    out.dynamic_size = ph.p_memsz;
                }
            }
            return out.segment_count != 0;
        }

        /// True if every page of `[start, end)` is mapped and readable.
        auto readable_range(std::uintptr_t start, std::uintptr_t end) -> bool {
            while (start < end) {
                const auto r = os::query(start);
                if (!r || r->free || !os::has(r->prot, os::access::read) || r->size == 0) {
                    return false;
                }
                start = r->base + r->size;
            }
            return true;
        }

        auto page_mask() -> std::uintptr_t {
            return ~(static_cast<std::uintptr_t>(os::info().page_size) - 1);
        }
    } // namespace

    auto find_module(std::uintptr_t address) -> std::expected<module_view, error> {
        module_view  view {};
        find_request req {.address   = address,
                          .page_mask = page_mask(),
                          .out       = &view,
                          .found     = false,
                          .index     = 0};
        // Runs under the loader lock, so it only copies; os::query runs after it returns.
        ::dl_iterate_phdr(
            [](dl_phdr_info *info, std::size_t /*size*/, void *data) -> int {
                auto       &r     = *static_cast<find_request *>(data);
                const bool  first = r.index++ == 0;
                module_view m {};
                if (!describe(*info, r.page_mask, m)) {
                    return 0;
                }
                m.main = first;
                for (std::size_t i = 0; i < m.segment_count; ++i) {
                    if (r.address >= m.segments.at(i).start && r.address < m.segments.at(i).end) {
                        *r.out  = m;
                        r.found = true;
                        return 1;
                    }
                }
                return 0;
            },
            &req);
        if (!req.found) {
            return make_error(errc::invalid_argument, address);
        }
        for (std::size_t i = 0; i < view.segment_count; ++i) {
            auto &s    = view.segments.at(i);
            s.readable = readable_range(s.start, s.end);
        }
        return view;
    }

    auto contains(const module_view &m, std::uintptr_t address, std::size_t size, bool need_read)
        -> bool {
        if (address + size < address) {
            return false;
        }
        for (std::size_t i = 0; i < m.segment_count; ++i) {
            const auto &s = m.segments.at(i);
            if (address >= s.start && address + size <= s.end && (s.readable || !need_read)) {
                return true;
            }
        }
        return false;
    }

    auto dyn_address(const module_view &m, std::uintptr_t value, std::size_t size)
        -> std::uintptr_t {
        if (contains(m, value, size, true)) {
            return value;
        }
        if (value + m.bias >= value && contains(m, value + m.bias, size, true)) {
            return value + m.bias;
        }
        return 0;
    }
} // namespace shng::detail::elf

namespace shng::elf {
    namespace {
        namespace de = detail::elf;

#ifdef SHNG_OS_FREEBSD
        // FreeBSD's <sys/elf_common.h> names DF_1_NOW DF_1_BIND_NOW.
        constexpr std::uintptr_t df_1_now = DF_1_BIND_NOW;
#else
        constexpr std::uintptr_t df_1_now = DF_1_NOW;
#endif

#if defined(SHNG_ARCH_X64) || defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64)
        using reloc_t                      = ElfW(Rela);
        constexpr ElfW(Sxword) reloc_table = DT_RELA;
        constexpr ElfW(Sxword) reloc_size  = DT_RELASZ;
        constexpr ElfW(Sxword) reloc_entry = DT_RELAENT;
#    ifdef SHNG_ARCH_X64
#        ifdef SHNG_OS_FREEBSD
        // FreeBSD's <sys/elf_common.h> names it R_X86_64_JMP_SLOT.
        constexpr std::uint32_t jump_slot = R_X86_64_JMP_SLOT;
#        else
        constexpr std::uint32_t jump_slot = R_X86_64_JUMP_SLOT;
#        endif
        constexpr std::uint32_t glob_dat = R_X86_64_GLOB_DAT;
#    elifdef SHNG_ARCH_RV64
        // RISC-V has no GLOB_DAT; a global's GOT slot takes an absolute 64-bit relocation.
        constexpr std::uint32_t jump_slot = R_RISCV_JUMP_SLOT;
        constexpr std::uint32_t glob_dat  = R_RISCV_64;
#    else
        constexpr std::uint32_t jump_slot = R_AARCH64_JUMP_SLOT;
        constexpr std::uint32_t glob_dat  = R_AARCH64_GLOB_DAT;
#    endif

        constexpr auto reloc_type(ElfW(Xword) info) -> std::uint32_t {
            return static_cast<std::uint32_t>(ELF64_R_TYPE(info));
        }
        constexpr auto reloc_sym(ElfW(Xword) info) -> std::size_t {
            return static_cast<std::size_t>(ELF64_R_SYM(info));
        }
#elif defined(SHNG_ARCH_X86) || defined(SHNG_ARCH_ARM32)
        using reloc_t                     = ElfW(Rel);
        constexpr ElfW(Sword) reloc_table = DT_REL;
        constexpr ElfW(Sword) reloc_size  = DT_RELSZ;
        constexpr ElfW(Sword) reloc_entry = DT_RELENT;
#    ifdef SHNG_ARCH_ARM32
        constexpr std::uint32_t jump_slot = R_ARM_JUMP_SLOT;
        constexpr std::uint32_t glob_dat  = R_ARM_GLOB_DAT;
        // A GOT slot a linker fills with the symbol's address through a data relocation.
        constexpr std::uint32_t abs_data = R_ARM_ABS32;
#    else
        constexpr std::uint32_t jump_slot = R_386_JMP_SLOT;
        constexpr std::uint32_t glob_dat  = R_386_GLOB_DAT;
#    endif

        constexpr auto reloc_type(ElfW(Word) info) -> std::uint32_t {
            return static_cast<std::uint32_t>(ELF32_R_TYPE(info));
        }
        constexpr auto reloc_sym(ElfW(Word) info) -> std::size_t {
            return static_cast<std::size_t>(ELF32_R_SYM(info));
        }
#else
#    error "safetyhook-ng: no ELF relocation types for this architecture"
#endif

#ifndef SHNG_ARCH_ARM32
        constexpr std::uint32_t abs_data = glob_dat;
#endif
        /// A slot that is always bound at load, as opposed to a possibly lazy JUMP_SLOT.
        constexpr auto is_data_slot(std::uint32_t type) -> bool {
            return type == glob_dat || type == abs_data;
        }

        /// The d_val and d_ptr entries find_got needs, as read from PT_DYNAMIC.
        struct dynamic_info {
            std::uintptr_t jmprel {};
            std::size_t    pltrelsz {};
            std::uintptr_t pltrel {};
            std::uintptr_t rel {};
            std::size_t    relsz {};
            std::size_t    relent {sizeof(reloc_t)};
            std::uintptr_t symtab {};
            std::size_t    syment {sizeof(ElfW(Sym))};
            std::uintptr_t strtab {};
            std::size_t    strsz {};
            /// DT_BIND_NOW, DF_BIND_NOW or DF_1_NOW: every slot was bound at load.
            bool bind_now {};
        };

        auto read_dynamic(const de::module_view &m) -> std::expected<dynamic_info, error> {
            const std::size_t n = m.dynamic_size / sizeof(ElfW(Dyn));
            if (m.dynamic == 0 || n == 0 ||
                !de::contains(m, m.dynamic, n * sizeof(ElfW(Dyn)), true)) {
                return make_error(errc::invalid_argument, m.dynamic);
            }
            const std::span entries {reinterpret_cast<const ElfW(Dyn) *>(m.dynamic), n};
            dynamic_info    d {};
            for (const auto &e : entries) {
                if (e.d_tag == DT_NULL) {
                    break;
                }
                const auto v = static_cast<std::uintptr_t>(e.d_un.d_val);
                switch (e.d_tag) {
                    case DT_JMPREL:
                        d.jmprel = v;
                        break;
                    case DT_PLTRELSZ:
                        d.pltrelsz = v;
                        break;
                    case DT_PLTREL:
                        d.pltrel = v;
                        break;
                    case reloc_table:
                        d.rel = v;
                        break;
                    case reloc_size:
                        d.relsz = v;
                        break;
                    case reloc_entry:
                        d.relent = v;
                        break;
                    case DT_SYMTAB:
                        d.symtab = v;
                        break;
                    case DT_SYMENT:
                        d.syment = v;
                        break;
                    case DT_STRTAB:
                        d.strtab = v;
                        break;
                    case DT_STRSZ:
                        d.strsz = v;
                        break;
                    case DT_BIND_NOW:
                        d.bind_now = true;
                        break;
                    case DT_FLAGS:
                        d.bind_now = d.bind_now || (v & DF_BIND_NOW) != 0;
                        break;
                    case DT_FLAGS_1:
                        d.bind_now = d.bind_now || (v & df_1_now) != 0;
                        break;
                    default:
                        break;
                }
            }
            if (d.symtab == 0 || d.strtab == 0 || d.strsz == 0 || d.syment < sizeof(ElfW(Sym)) ||
                d.relent != sizeof(reloc_t) || (d.jmprel == 0 && d.pltrelsz != 0) ||
                (d.rel == 0 && d.relsz != 0) ||
                (d.jmprel != 0 && d.pltrel != static_cast<std::uintptr_t>(reloc_table))) {
                return make_error(errc::invalid_argument, m.dynamic);
            }
            d.strtab = de::dyn_address(m, d.strtab, d.strsz);
            d.symtab = de::dyn_address(m, d.symtab, sizeof(ElfW(Sym)));
            if (d.strtab == 0 || d.symtab == 0) {
                return make_error(errc::invalid_argument, m.dynamic);
            }
            return d;
        }

        /// The name of the symbol `sym` refers to if it is `symbol`, else null. Fails with
        /// errc::invalid_argument if the symbol table entry lies outside the module.
        auto symbol_name(const de::module_view &m,
                         const dynamic_info    &d,
                         std::size_t            sym,
                         std::string_view       symbol) -> std::expected<const char *, error> {
            const std::uintptr_t sym_at = d.symtab + (sym * d.syment);
            if (sym_at < d.symtab || !de::contains(m, sym_at, sizeof(ElfW(Sym)), true)) {
                return make_error(errc::invalid_argument, sym_at);
            }
            const auto &s    = *reinterpret_cast<const ElfW(Sym) *>(sym_at);
            const auto  name = static_cast<std::size_t>(s.st_name);
            // read_dynamic checked that the whole string table is readable.
            if (name >= d.strsz || d.strsz - name <= symbol.size()) {
                return nullptr;
            }
            const char *str = reinterpret_cast<const char *>(d.strtab + name);
            if (str[symbol.size()] != '\0' || std::memcmp(str, symbol.data(), symbol.size()) != 0) {
                return nullptr;
            }
            return str;
        }

        /// Adds the slot at link-time address `offset` to `out` unless it is there already.
        /// `resolved` is ORed into the slot's got_slots::resolved flag.
        auto
            add_slot(const de::module_view &m, std::uintptr_t offset, bool resolved, got_slots &out)
                -> std::expected<void, error> {
            const std::uintptr_t slot = m.bias + offset;
            if (slot % alignof(void *) != 0 || !de::contains(m, slot, sizeof(void *), true)) {
                return make_error(errc::invalid_argument, slot);
            }
            auto *const p = reinterpret_cast<void **>(slot);
            for (std::size_t i = 0; i < out.count; ++i) {
                if (out.slots.at(i) == p) {
                    out.resolved.at(i) = out.resolved.at(i) || resolved;
                    return {};
                }
            }
            if (out.count == max_got_slots) {
                return make_error(errc::not_enough_space, slot);
            }
            out.resolved.at(out.count) = resolved;
            out.slots.at(out.count++)  = p;
            return {};
        }

        /// Collects the slots of one relocation table whose JUMP_SLOT or GLOB_DAT entries name
        /// `symbol`.
        auto scan(const de::module_view &m,
                  const dynamic_info    &d,
                  std::uintptr_t         table,
                  std::size_t            size,
                  std::string_view       symbol,
                  got_slots             &out) -> std::expected<void, error> {
            if (size == 0) {
                return {};
            }
            const std::uintptr_t at = de::dyn_address(m, table, size);
            if (at == 0) {
                return make_error(errc::invalid_argument, table);
            }
            const std::span relocs {reinterpret_cast<const reloc_t *>(at), size / sizeof(reloc_t)};
            for (const auto &r : relocs) {
                const auto type = reloc_type(r.r_info);
                const auto sym  = reloc_sym(r.r_info);
                if ((type != jump_slot && !is_data_slot(type)) || sym == 0) {
                    continue;
                }
                const auto name = symbol_name(m, d, sym, symbol);
                if (!name) {
                    return std::unexpected {name.error()};
                }
                if (*name == nullptr) {
                    continue;
                }
                // A GLOB_DAT slot is always bound at load; a JUMP_SLOT may still be lazy.
                const bool resolved = is_data_slot(type) || d.bind_now;
                if (auto added = add_slot(m, r.r_offset, resolved, out); !added) {
                    return added;
                }
                out.name = *name;
            }
            return {};
        }

        struct base_request {
            const char    *suffix;
            std::uintptr_t page_mask;
            std::uintptr_t base;
        };
    } // namespace

    auto module_base(const char *path_suffix) -> std::expected<std::uintptr_t, error> {
        if (path_suffix != nullptr && *path_suffix == '\0') {
            return make_error(errc::invalid_argument);
        }
        base_request req {.suffix = path_suffix, .page_mask = de::page_mask(), .base = 0};
        ::dl_iterate_phdr(
            [](dl_phdr_info *info, std::size_t /*size*/, void *data) -> int {
                auto &r = *static_cast<base_request *>(data);
                if (r.suffix != nullptr) {
                    const std::string_view name {info->dlpi_name != nullptr ? info->dlpi_name : ""};
                    const std::string_view suffix {r.suffix};
                    if (!name.ends_with(suffix)) {
                        return 0;
                    }
                    // Only whole path components match, so "b.so" does not find "libb.so".
                    const std::size_t cut = name.size() - suffix.size();
                    if (cut != 0 && !name.substr(0, cut).ends_with('/') &&
                        !suffix.starts_with('/')) {
                        return 0;
                    }
                }
                // The first entry is the main executable.
                de::module_view m {};
                if (!de::describe(*info, r.page_mask, m)) {
                    return r.suffix == nullptr ? 1 : 0;
                }
                r.base = m.segments.front().start;
                for (std::size_t i = 1; i < m.segment_count; ++i) {
                    r.base = std::min(r.base, m.segments.at(i).start);
                }
                return 1;
            },
            &req);
        if (req.base == 0) {
            return make_error(errc::invalid_argument);
        }
        return req.base;
    }

    auto find_got(std::uintptr_t module, std::string_view symbol)
        -> std::expected<got_slots, error> {
        if (module == 0 || symbol.empty()) {
            return make_error(errc::invalid_argument, module);
        }
        const auto m = de::find_module(module);
        if (!m) {
            return std::unexpected {m.error()};
        }
        const auto d = read_dynamic(*m);
        if (!d) {
            return std::unexpected {d.error()};
        }
        got_slots out {};
        if (auto r = scan(*m, *d, d->jmprel, d->pltrelsz, symbol, out); !r) {
            return std::unexpected {r.error()};
        }
        if (auto r = scan(*m, *d, d->rel, d->relsz, symbol, out); !r) {
            return std::unexpected {r.error()};
        }
        if (out.count == 0) {
            return make_error(errc::invalid_argument, module);
        }
        return out;
    }
} // namespace shng::elf

namespace shng::detail {
    namespace {
        /// Looks `name` up from the module's own handle, which also searches its dependencies,
        /// so it finds what a module loaded with RTLD_LOCAL imports.
        auto module_dlsym(const elf::module_view &m, const char *name) -> void * {
            void *const handle = ::dlopen(m.main ? nullptr : m.name, RTLD_LAZY | RTLD_NOLOAD);
            if (handle == nullptr) {
                return nullptr;
            }
            void *const sym = ::dlsym(handle, name);
            ::dlclose(handle);
            return sym;
        }
    } // namespace

    auto got_original(std::uintptr_t                  module,
                      const shng::elf::got_slots     &found,
                      std::span<const std::uintptr_t> values)
        -> std::expected<std::uintptr_t, error> {
        const auto m = elf::find_module(module);
        if (!m) {
            return std::unexpected {m.error()};
        }
        std::size_t i = 0;
        for (const auto v : values.first(std::min<std::size_t>(values.size(), found.count))) {
            if (v != 0 && (found.resolved.at(i) || !elf::contains(*m, v, 1, false))) {
                return v;
            }
            ++i;
        }
        if (found.name == nullptr) {
            return make_error(errc::invalid_argument, module);
        }
        // Only called from got_hook::create, never while threads are frozen.
        void *sym = ::dlsym(RTLD_DEFAULT, found.name);
        if (sym == nullptr) {
            sym = module_dlsym(*m, found.name);
        }
        if (sym == nullptr) {
            return make_error(errc::invalid_argument, module);
        }
        return reinterpret_cast<std::uintptr_t>(sym);
    }
} // namespace shng::detail
