#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <atomic>
#include <expected>
#include <span>
#include <type_traits>
#include <utility>

#include <safetyhook-ng/config.hpp>
#include <safetyhook-ng/detail/engine.hpp>
#include <safetyhook-ng/detail/insn.hpp>
#include <safetyhook-ng/error.hpp>
#include <safetyhook-ng/options.hpp>
#include <safetyhook-ng/os.hpp>
#include <safetyhook-ng/policy/alloc.hpp>
#include <safetyhook-ng/policy/default_policies.hpp>
#include <safetyhook-ng/policy/threads.hpp>

namespace shng {
    namespace detail {
        /// Thunk allocations stay this far from the site, so a rel32 from the end of the
        /// branch (ARM64: an imm26 from the branch itself; RV64: an AUIPC/JALR pair from the
        /// site, call_site_jal_reach for a JAL; ARM32: a T32 `BL`, call_site_a32_reach for an
        /// A32 site) reaches every byte of them.
#ifdef SHNG_ARCH_ARM64
        inline constexpr std::uintptr_t call_site_reach = (std::uintptr_t {1} << 27) - 16;
        /// Offset of the 8-byte jump target in the ARM64 thunk `LDR x16, #8; BR x16; .quad`.
        inline constexpr std::size_t call_site_thunk_target = 8;
        inline constexpr std::size_t call_site_thunk_size   = 16;
        /// Instructions of the thunk a thread may be stopped at, 4 bytes apart.
        inline constexpr std::size_t call_site_thunk_insns = 2;
#elifdef SHNG_ARCH_RV64
        /// A page inside the AUIPC/JALR reach, [-2 GiB - 2 KiB, +2 GiB - 2 KiB).
        inline constexpr std::uintptr_t call_site_reach = (std::uintptr_t {1} << 31) - 4096;
        /// JAL reach, [-1 MiB, +1 MiB), less the thunk.
        inline constexpr std::uintptr_t call_site_jal_reach = (std::uintptr_t {1} << 20) - 32;
        /// Offset of the 8-byte jump target in the RV64 thunk
        /// `AUIPC t1, 0; LD t1, 16(t1); JALR x0, 0(t1); NOP; .quad`.
        inline constexpr std::size_t call_site_thunk_target = 16;
        inline constexpr std::size_t call_site_thunk_size   = 24;
        inline constexpr std::size_t call_site_thunk_insns  = 3;
#elifdef SHNG_ARCH_ARM32
        /// T32 `BL` reach, [-16 MiB, +16 MiB) from the site + 4, less a margin.
        inline constexpr std::uintptr_t call_site_reach = (std::uintptr_t {1} << 24) - 16;
        /// A32 `BL` reach, [-32 MiB, +32 MiB) from the site + 8, less a margin.
        inline constexpr std::uintptr_t call_site_a32_reach = (std::uintptr_t {1} << 25) - 16;
        /// Offset of the 4-byte jump target in the ARM32 thunk, `LDR pc, [pc, #-4]; .word` in
        /// A32 or `LDR.W pc, [pc, #0]; .word` in T32, at a 4-aligned address.
        inline constexpr std::size_t call_site_thunk_target = 4;
        inline constexpr std::size_t call_site_thunk_size   = 8;
        inline constexpr std::size_t call_site_thunk_insns  = 1;
#else
        inline constexpr std::uintptr_t call_site_reach       = (std::uintptr_t {1} << 31) - 16;
        inline constexpr std::size_t    call_site_thunk_size  = 16;
        inline constexpr std::size_t    call_site_thunk_insns = 1;
#endif

        /// Everything needed to enable and disable one call-site hook.
        struct call_site_plan {
            /// Address of the `call rel32` or `jmp rel32` (ARM64: `BL` or `B`; RV64: `JAL ra`,
            /// or the `AUIPC ra` of an `AUIPC ra; JALR ra` pair; ARM32: the `BL` or `BLX imm`,
            /// bit 0 clear).
            std::uintptr_t site {};
            /// Address of the bytes the hook rewrites: the 4 displacement bytes on x86/x64. On
            /// ARM64, RV64 and ARM32 the whole instruction (both words of an RV64 pair) is
            /// rewritten, so this is `site` and the displacements are instruction bytes.
            std::uintptr_t disp_address {};
            /// The first disp_size bytes are used: 4, or 8 for an RV64 pair.
            std::array<std::uint8_t, 8> old_disp {};
            std::array<std::uint8_t, 8> new_disp {};
            std::size_t                 disp_size {};
            /// RV64 pair: site + 4. A thread stopped there has run only an AUIPC into ra, which
            /// the JALR overwrites, so it is mapped back to `site`. 0 for every other site.
            std::uintptr_t mid_site {};
            /// Branch target before the hook; on ARM32 with bit 0 set for a Thumb callee.
            std::uintptr_t old_target {};
            /// True if `new_disp` targets the thunk rather than the destination.
            bool                                           needs_thunk {};
            std::array<std::uint8_t, call_site_thunk_size> thunk {};
            std::size_t                                    thunk_size {};
        };

        /// How far from the site a thunk for the branch `i` may lie: call_site_reach, or on
        /// RV64 call_site_jal_reach for a `JAL ra` site, and on ARM32 call_site_a32_reach for an
        /// A32 site.
        constexpr auto call_site_thunk_reach([[maybe_unused]] const decode::insn &i)
            -> std::uintptr_t {
#ifdef SHNG_ARCH_RV64
            return i.length == 4 ? call_site_jal_reach : call_site_reach;
#elifdef SHNG_ARCH_ARM32
            return i.thumb ? call_site_reach : call_site_a32_reach;
#else
            return call_site_reach;
#endif
        }

        /// Decodes the instruction at `site`. Fails with errc::invalid_argument for a null
        /// site, one that is not mapped and readable, or an instruction other than a `call` or
        /// `jmp` with a 4-byte relative displacement (so `jmp rel8` is rejected; on ARM64 anything
        /// but `B`/`BL` imm26, or a site that is not 4-byte aligned; on RV64 anything but `JAL ra`
        /// or `AUIPC ra; JALR ra, lo(ra)`, or an odd site; on ARM32 anything but A32 `BL<c>` or
        /// `BLX imm` or T32 `BL` or `BLX imm`, with bit 0 of `site` selecting T32, or an A32 site
        /// that is not 4-byte aligned), and with the decoder's error if the bytes do not decode.
        /// An RV64 pair comes back as one 8-byte rel_call: `raw` is the AUIPC word, `bytes` holds
        /// both words and `target` is where the pair goes. An ARM32 site comes back at its code
        /// address, bit 0 clear, with `thumb` set for T32.
        SHNG_API auto analyze_call_site(std::uintptr_t site) -> std::expected<decode::insn, error>;

        /// Computes the displacement that sends the branch `i` to `destination`. If the
        /// destination is out of rel32 reach (x64), B reach (ARM64), or JAL or AUIPC/JALR reach
        /// (RV64), the displacement targets `thunk`, which must be within reach and at least 14
        /// bytes (ARM64: 16, RV64: 24, both 8-byte aligned at its exec and write address), and
        /// the plan carries the absolute jump to write there: `jmp [rip+0]; .quad` on x64,
        /// `LDR x16, #8; BR x16; .quad` on ARM64, `AUIPC t1, 0; LD t1, 16(t1); JALR x0, 0(t1);
        /// NOP; .quad` on RV64.
        ///
        /// On ARM32 bit 0 of `destination` selects its state. The site is re-encoded in place as
        /// `BL` to a destination in its own state, else `BLX imm`, keeping an A32 `BL`'s
        /// condition, when that reaches. Otherwise, and for a conditional A32 `BL` to Thumb code
        /// (`BLX imm` has no condition), it becomes `BL` (with its condition) to `thunk`, which
        /// must be in `BL` reach, at least 8 bytes and 4-byte aligned at its exec and write
        /// address, and gets `LDR pc, [pc, #-4]; .word` (A32 site) or `LDR.W pc, [pc, #0]; .word`
        /// (T32 site): the load interworks and clobbers nothing.
        ///
        /// Fails with errc::invalid_argument for a null destination (on ARM64 also one that is
        /// not 4-byte aligned, on RV64 an odd one, on ARM32 an A32 one, bit 0 clear, that is not
        /// 4-byte aligned, or a misaligned thunk) or an instruction analyze_call_site would
        /// reject, with errc::ip_relative_out_of_range if a thunk is needed and `thunk` is null
        /// or out of reach, and with errc::not_enough_space if it is too small. Reads and writes
        /// nothing.
        SHNG_API auto plan_call_site(const decode::insn      &i,
                                     std::uintptr_t           destination,
                                     const alloc::allocation *thunk)
            -> std::expected<call_site_plan, error>;

        /// Signature-independent part of call_site_hook.
        template<policy_pack P>
        class basic_call_site_hook {
          public:
            basic_call_site_hook()                                                 = default;
            basic_call_site_hook(const basic_call_site_hook &)                     = delete;
            auto operator=(const basic_call_site_hook &) -> basic_call_site_hook & = delete;
            basic_call_site_hook(basic_call_site_hook &&other) noexcept
                : s_(std::exchange(other.s_, {})) {}
            auto operator=(basic_call_site_hook &&other) noexcept -> basic_call_site_hook & {
                if (this != &other) {
                    reset();
                    s_ = std::exchange(other.s_, {});
                }
                return *this;
            }
            ~basic_call_site_hook() { reset(); }

            /// Analyzes, allocates a thunk only if the destination is out of reach, plans, then
            /// enables unless `o.start_disabled`; see call_site_hook::create.
            [[nodiscard]] static auto
                create(std::uintptr_t site, std::uintptr_t destination, const options &o)
                    -> std::expected<basic_call_site_hook, error> {
                if (site == 0 || destination == 0) {
                    return make_error(errc::invalid_argument, site);
                }
                // Rewriting a breakpoint hook's instruction would overwrite its trap, or leave
                // its slot running the old branch. A software trap at the site does not decode
                // as a call, so it is looked for before decoding (ARM32: bit 0 of the site
                // clear), and the whole instruction after.
#ifdef SHNG_ARCH_ARM32
                const std::uintptr_t code = site & ~std::uintptr_t {1};
#else
                const std::uintptr_t code = site;
#endif
                if (const auto trap = bp::published_in(code, code + 1); trap != 0) {
                    return make_error(errc::invalid_argument, trap);
                }
                const auto i = analyze_call_site(site);
                if (!i) {
                    return std::unexpected {i.error()};
                }
                if (const auto trap = bp::published_in(i->address, i->address + i->length);
                    trap != 0) {
                    return make_error(errc::invalid_argument, trap);
                }
#ifdef SHNG_ARCH_ARM64
                // Checked before out_of_reach, so a misaligned destination allocates no thunk.
                if (destination % 4 != 0) {
                    return make_error(errc::invalid_argument, site);
                }
#elifdef SHNG_ARCH_RV64
                if (destination % 2 != 0) {
                    return make_error(errc::invalid_argument, site);
                }
#elifdef SHNG_ARCH_ARM32
                // Bit 0 clear selects A32, which is word-aligned code.
                if ((destination & 3U) == 2U) {
                    return make_error(errc::invalid_argument, site);
                }
#endif
                alloc::allocation thunk {};
                if (out_of_reach(*i, destination)) {
                    const auto mem = P::alloc::allocate(
                        call_site_thunk_size,
                        alloc::range_around(site, site, call_site_thunk_reach(*i)),
                        o);
                    if (!mem) {
                        return std::unexpected {mem.error()};
                    }
                    thunk = *mem;
                }
                const auto plan =
                    plan_call_site(*i, destination, thunk.exec != 0 ? &thunk : nullptr);
                if (!plan) {
                    if (thunk.exec != 0) {
                        P::alloc::free(thunk);
                    }
                    return std::unexpected {plan.error()};
                }
                if (plan->needs_thunk) {
                    std::memcpy(reinterpret_cast<void *>(thunk.write),
                                plan->thunk.data(),
                                plan->thunk_size);
                    os::flush_icache(thunk.exec, plan->thunk_size);
                }

                basic_call_site_hook hook;
                hook.s_ = state {.site         = site,
                                 .disp_address = plan->disp_address,
                                 .old_disp     = plan->old_disp,
                                 .new_disp     = plan->new_disp,
                                 .disp_size    = plan->disp_size,
                                 .mid_site     = plan->mid_site,
                                 .old_target   = plan->old_target,
                                 .destination  = destination,
                                 .thunk        = thunk,
                                 .enabled      = false,
                                 .published    = false,
                                 .opts         = o};
                // On failure the hook is destroyed never published, which frees the thunk.
                if (!o.start_disabled) {
                    if (auto r = hook.enable(); !r) {
                        return std::unexpected {r.error()};
                    }
                }
                return hook;
            }

            [[nodiscard]] auto site() const -> std::uintptr_t { return s_.site; }
            [[nodiscard]] auto original() const -> std::uintptr_t { return s_.old_target; }
            [[nodiscard]] auto destination() const -> std::uintptr_t { return s_.destination; }
            [[nodiscard]] auto enabled() const -> bool { return s_.enabled; }
            explicit           operator bool() const { return s_.site != 0; }

            [[nodiscard]] auto enable() -> std::expected<void, error> {
                if (s_.site == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (s_.enabled) {
                    return make_error(errc::already_enabled, s_.site);
                }
                // From the instruction's start (ARM32: bit 0 of the site clear), not the
                // displacement's: x86 keeps its opcode in front.
#ifdef SHNG_ARCH_ARM32
                const std::uintptr_t code = s_.site & ~std::uintptr_t {1};
#else
                const std::uintptr_t code = s_.site;
#endif
                if (const auto trap = bp::published_in(code, s_.disp_address + s_.disp_size);
                    trap != 0) {
                    return make_error(errc::invalid_argument, trap);
                }
                // No instruction moves, so the site maps to itself. Trap policies pick the pages
                // to trap from the maps, so this puts the site's page under the freeze.
                maps_buffer       maps {};
                const std::size_t count = site_maps(maps, false);
                const auto        wrote =
                    write_frozen(std::span {maps}.first(count), s_.old_disp, s_.new_disp);
                if (!wrote) {
                    return std::unexpected {wrote.error()};
                }
                if (!*wrote) {
                    return make_error(errc::invalid_argument, s_.site);
                }
                s_.enabled   = true;
                s_.published = true;
                P::observer::on_patch(s_.disp_address,
                                      bytes(s_.old_disp),
                                      bytes(s_.new_disp),
                                      patch_kind::call_site);
                return {};
            }

            [[nodiscard]] auto disable() -> std::expected<void, error> {
                if (s_.site == 0) {
                    return make_error(errc::invalid_argument);
                }
                if (!s_.enabled) {
                    return make_error(errc::not_enabled, s_.site);
                }
                // The site maps to itself, as on enable. A thread stopped on the thunk has
                // already taken the branch, so it continues at the old target as if the hook
                // were never there; on ARM32, with an old target in the other state, it stays on
                // the thunk and runs its interworking load instead.
                maps_buffer       maps {};
                const std::size_t count = site_maps(maps, true);
                const auto        wrote =
                    write_frozen(std::span {maps}.first(count), s_.new_disp, s_.old_disp);
                if (!wrote) {
                    return std::unexpected {wrote.error()};
                }
                s_.enabled = false;
                if (*wrote) {
                    P::observer::on_unpatch(s_.disp_address,
                                            bytes(s_.old_disp),
                                            patch_kind::call_site);
                }
                return {};
            }

            void reset() {
                if (s_.site == 0) {
                    return;
                }
                if (s_.enabled) {
                    std::ignore = disable();
                }
                // Once the site has branched to the thunk, a later hook may have recorded it as
                // its original, so only a thunk that was never published is freed.
                if (s_.thunk.exec != 0 && !s_.published) {
                    P::alloc::free(s_.thunk);
                }
#if defined(SHNG_ARCH_ARM64) || defined(SHNG_ARCH_RV64) || defined(SHNG_ARCH_ARM32)
                // A published thunk forwards to the old target from now on, so a later hook
                // chained to it no longer reaches this hook's destination. The literal is one
                // pointer-sized, aligned word.
                if (s_.thunk.exec != 0 && s_.published) {
                    std::atomic_ref<std::uintptr_t> {*reinterpret_cast<std::uintptr_t *>(
                                                         s_.thunk.write + call_site_thunk_target)}
                        .store(s_.old_target, std::memory_order_release);
                }
#endif
                s_ = {};
            }

          private:
            using disp_bytes = std::array<std::uint8_t, 8>;
            /// The site, an RV64 pair's second word, and each thunk instruction.
            using maps_buffer = std::array<threads::ip_map, 2 + call_site_thunk_insns>;

            struct state {
                std::uintptr_t    site {};
                std::uintptr_t    disp_address {};
                disp_bytes        old_disp {};
                disp_bytes        new_disp {};
                std::size_t       disp_size {};
                std::uintptr_t    mid_site {};
                std::uintptr_t    old_target {};
                std::uintptr_t    destination {};
                alloc::allocation thunk {};
                bool              enabled {};
                /// The site has branched to the thunk at least once.
                bool    published {};
                options opts {};
            };

            [[nodiscard]] auto bytes(const disp_bytes &disp) const
                -> std::span<const std::uint8_t> {
                return std::span {disp}.first(s_.disp_size);
            }

            /// Fills `out` with the site mapped to itself, an RV64 pair's second word mapped to
            /// the site, and with `thunk`, each thunk instruction mapped to the old target (on
            /// ARM32 only when the old target is in the thunk's state). Returns how many entries
            /// it wrote.
            [[nodiscard]] auto site_maps(maps_buffer &out, bool thunk) const -> std::size_t {
#ifdef SHNG_ARCH_ARM32
                // Bit 0 selects Thumb; the instruction starts at the address without it. The
                // thunk is in the site's state, and a remapped thread keeps its state, so only an
                // old target in that state takes the thread. Otherwise the thread is left on the
                // thunk, whose one load interworks to whatever its literal holds: the destination,
                // or the old target once reset retargets it, each a valid callee. It is never sent
                // back to the site, which may hold another hook's patch by now.
                const std::uintptr_t at        = s_.site & ~std::uintptr_t {1};
                const bool           map_thunk = ((s_.old_target ^ s_.site) & 1U) == 0;
                const std::uintptr_t thunk_to  = s_.old_target & ~std::uintptr_t {1};
#else
                const std::uintptr_t at        = s_.site;
                const bool           map_thunk = true;
                const std::uintptr_t thunk_to  = s_.old_target;
#endif
                std::size_t n = 0;
                out.at(n++)   = {.from = at, .to = at};
                if (s_.mid_site != 0) {
                    out.at(n++) = {.from = s_.mid_site, .to = at};
                }
                if (thunk && map_thunk && s_.thunk.exec != 0) {
                    for (std::size_t k = 0; k < call_site_thunk_insns; ++k) {
                        out.at(n++) = {.from = s_.thunk.exec + (4 * k), .to = thunk_to};
                    }
                }
                return n;
            }

            static auto out_of_reach([[maybe_unused]] const decode::insn &i,
                                     [[maybe_unused]] std::uintptr_t      destination) -> bool {
#ifdef SHNG_ARCH_X64
                const auto delta = static_cast<std::intptr_t>(destination - (i.address + i.length));
                return delta < INT32_MIN || delta > INT32_MAX;
#elifdef SHNG_ARCH_RV64
                // The site and the destination are both even by now. JAL reaches
                // [-1 MiB, +1 MiB), an AUIPC/JALR pair [-2 GiB - 2 KiB, +2 GiB - 2 KiB).
                const auto delta = static_cast<std::intptr_t>(destination - i.address);
                if (i.length == 4) {
                    constexpr std::intptr_t reach = std::intptr_t {1} << 20;
                    return delta < -reach || delta >= reach;
                }
                constexpr std::intptr_t reach = std::intptr_t {1} << 31;
                return delta < -reach - 2048 || delta >= reach - 2048;
#elifdef SHNG_ARCH_ARM64
                // B/BL imm26 counts from the branch itself and reaches [-128 MiB, +128 MiB).
                // Site and destination are both 4-byte aligned by now.
                constexpr std::intptr_t reach = std::intptr_t {1} << 27;
                const auto              delta = static_cast<std::intptr_t>(destination - i.address);
                return delta < -reach || delta >= reach;
#elifdef SHNG_ARCH_ARM32
                // Reach depends on both states and, for a conditional A32 BL, on whether a state
                // change is needed, so the planner, which reads and writes nothing, decides.
                const auto direct = plan_call_site(i, destination, nullptr);
                return !direct && direct.error().code == errc::ip_relative_out_of_range;
#else
                // Address arithmetic wraps at 32 bits, so every destination is in reach.
                return false;
#endif
            }

            /// Writes `to` over the displacement if it still holds `from`, with threads frozen.
            /// True if it was written, false if the site held something else and was left alone.
            auto write_frozen(std::span<const threads::ip_map> maps,
                              const disp_bytes                &from,
                              const disp_bytes                &to) -> std::expected<bool, error> {
                if constexpr (requires { P::memory::prepare(); }) {
                    P::memory::prepare();
                }
                bool wrote = false;
                auto write = [&]() -> std::expected<void, error> {
                    if (std::memcmp(reinterpret_cast<const void *>(s_.disp_address),
                                    from.data(),
                                    s_.disp_size) != 0) {
                        return {};
                    }
                    auto r = P::memory::write(s_.disp_address, bytes(to));
                    wrote  = r.has_value();
                    return r;
                };
                if (auto r =
                        P::threads::template run_frozen<typename P::memory>(maps, write, s_.opts);
                    !r) {
                    return std::unexpected {r.error()};
                }
                return wrote;
            }

            state s_ {};
        };
    } // namespace detail

    /// Redirects one `call rel32` or `jmp rel32` instruction to a function with the same
    /// signature by rewriting its 4-byte displacement; the rest of the code is untouched.
    /// `Sig` is any function type, variadic and noexcept ones included, with a calling
    /// convention where the function has one. original() is the old branch target, so the
    /// destination can call it. On ARM64 the site is a `BL` or `B` imm26 (+/-128 MiB), and the
    /// whole 4-byte instruction word is rewritten. On RV64 the site is a call in one of two
    /// shapes, rewritten whole in the same shape: `JAL ra` (4 bytes, +/-1 MiB), or the unrelaxed
    /// `AUIPC ra, hi; JALR ra, lo(ra)` (8 bytes, +/-2 GiB); tail calls and other jumps are not
    /// call sites there. On ARM32 the site is a call, A32 `BL<c>` or `BLX imm` (+/-32 MiB) or
    /// T32 `BL` or `BLX imm` (+/-16 MiB), with bit 0 of the site selecting T32, and the whole
    /// 4-byte instruction is rewritten. Bit 0 of the destination selects its state, and the site
    /// becomes `BL` to a destination in its own state and `BLX imm` to one in the other, so
    /// original() keeps the old callee's state bit. A T32 site inside an IT block cannot be
    /// recognised as one; every form written there (`BL`, `BLX imm`) is valid as the last
    /// instruction of an IT block, which is the only place a call may sit in one.
    ///
    /// Callers must follow the psABI's call-clobber rules, on every architecture: the destination
    /// may clobber every register the psABI lets a call clobber. A caller built to rely on a
    /// narrower set for the callee at the site, as GCC does with -fipa-ra (on by default from -O2)
    /// for a direct call to a function that binds locally, may keep a value in such a register
    /// across the call, and redirecting the site breaks it. Build such callers with -fno-ipa-ra.
    ///
    /// Lifetime: move-only; destroying or resetting the hook disables it. The code at the site
    /// must stay mapped while the hook is enabled. A thread already running the destination
    /// when the hook is disabled keeps running it, so keep the destination callable until such
    /// calls are done. Once the site has branched to a thunk (x64, ARM64, RV64 or ARM32, far
    /// destination), a later hook may have recorded the thunk as its original, so its 16-byte
    /// (RV64: 24-byte, ARM32: 8-byte) allocation is never freed. On x64 it keeps jumping to the
    /// destination. On ARM64, RV64 and ARM32 reset retargets it to the old target with one
    /// aligned atomic store of its literal, so a later hook chained to it then reaches the
    /// original instead; disable alone leaves it at the destination. A thunk that was never
    /// published (a failed create, or start_disabled without an enable) is freed on reset.
    ///
    /// Stacking: a later hook on the same site records the earlier hook's destination (or
    /// thunk) as its original. Hooks on one site must be reset or destroyed in reverse order of
    /// creation. Disabling writes the old displacement back only if the site still holds this
    /// hook's, so resetting an earlier hook first leaves the later one in place, but the later
    /// hook's reset then writes back the earlier hook's destination (or thunk, which on ARM64
    /// and RV64 forwards to the original once the earlier hook is reset). An enable fails once the
    /// site no longer holds the displacement found at create.
    ///
    /// Threading: the displacement is written inside P::threads::run_frozen, since it sits
    /// inside an instruction another thread may be about to execute, and on x86 it is neither
    /// aligned nor guaranteed to stay within one cache line (the ARM64 word is aligned, and a
    /// B/BL may be replaced by another while other threads run, but the freeze is kept for
    /// uniform semantics and ip remapping). No instruction is moved, so both enable
    /// and disable pass the site mapped to itself: a no-op for policies that suspend every
    /// thread, and the page a trap policy (threads::win_trap) must trap, or fall back to
    /// suspending everything if it cannot. On RV64 a thread stopped between the two words of a
    /// pair has run only the AUIPC into ra, which the JALR overwrites, so enable and disable
    /// both map it back to the site. The displacement is compared with the expected one
    /// inside run_frozen, right before the write. Disabling also remaps a thread stopped on the
    /// thunk (any of its instructions) to the old target. On ARM32 that holds only for an old
    /// target in the site's state; across states a remapped thread would keep the wrong state,
    /// so a thread on the thunk is left there and runs its one interworking load to whatever the
    /// literal holds, the destination or, after reset, the old target. A thread on the thunk is
    /// never sent back to the site, which may hold another hook's patch by then. The observer
    /// sees on_unpatch only when disable actually writes the old displacement back. A hook object
    /// itself is not thread-safe.
    template<class Sig, policy_pack P = default_policies>
        requires std::is_function_v<Sig>
    class call_site_hook {
      public:
        using fn_type = Sig *;

        /// Redirects the `call rel32` or `jmp rel32` at `site` to `destination`, recording
        /// its old target as original(). On x64, a destination out of rel32 reach of the
        /// site gets a 14-byte absolute-jump thunk from P::alloc within reach, which the
        /// displacement then targets; on ARM64, a destination out of B reach gets a 16-byte
        /// `LDR x16, #8; BR x16; .quad` thunk within B reach, which clobbers x16 on the way
        /// into the destination as a linker veneer would. On RV64, a destination out of the
        /// site's reach gets a 24-byte `AUIPC t1, 0; LD t1, 16(t1); JALR x0, 0(t1); NOP; .quad`
        /// thunk within it (+/-1 MiB for `JAL ra`, so near memory must be found there), which
        /// clobbers t1, dead at every function entry under the psABI's call-clobber rules (see
        /// the class docs for callers built to narrower ones). On ARM32, a destination out of
        /// reach, and Thumb code called from a conditional A32 `BL` (`BLX imm` has no condition),
        /// get an 8-byte `LDR pc, [pc, #-4]; .word` (A32 site) or `LDR.W pc, [pc, #0]; .word`
        /// (T32 site) thunk within `BL` reach, which the site then calls with `BL`, keeping its
        /// condition; the load interworks and clobbers nothing. Nothing is allocated otherwise.
        /// Unless `o.start_disabled`, the hook is then enabled. Fails with
        /// errc::invalid_argument for a null site or destination, a site that is not mapped and
        /// readable, or one that is not a `call`/`jmp` with a 4-byte displacement (`jmp rel8`,
        /// `jcc`, indirect branches and other instructions are rejected; on ARM64 anything but
        /// `B`/`BL` imm26, and a site or destination that is not 4-byte aligned; on RV64 anything
        /// but the two call shapes, and an odd site or destination; on ARM32 anything but the
        /// four call forms, an A32 site that is not 4-byte aligned, and an A32 destination, bit 0
        /// clear, that is not 4-byte aligned); with the
        /// allocator's error if no thunk fits within reach; and with the memory or thread
        /// policy's error from enable. A failed create leaves the site unchanged and nothing
        /// allocated.
        [[nodiscard]] static auto create(void *site, fn_type destination, const options &o = {})
            -> std::expected<call_site_hook, error> {
            auto hook = detail::basic_call_site_hook<P>::create(
                reinterpret_cast<std::uintptr_t>(site),
                reinterpret_cast<std::uintptr_t>(destination),
                o);
            if (!hook) {
                return std::unexpected {hook.error()};
            }
            call_site_hook out;
            out.hook_ = std::move(*hook);
            return out;
        }

        /// The branch target before the hook, called directly (not through the site); null
        /// for an empty hook.
        [[nodiscard]] auto original() const -> fn_type {
            return reinterpret_cast<fn_type>(hook_.original());
        }
        /// Address of the hooked branch instruction, as given to create (on ARM32 with bit 0 set
        /// for a T32 site); 0 for an empty hook.
        [[nodiscard]] auto site() const -> std::uintptr_t { return hook_.site(); }
        [[nodiscard]] auto destination() const -> fn_type {
            return reinterpret_cast<fn_type>(hook_.destination());
        }
        /// Writes the new displacement. errc::already_enabled if the hook is enabled,
        /// errc::invalid_argument if the site no longer holds the displacement found at
        /// create.
        [[nodiscard]] auto enable() -> std::expected<void, error> { return hook_.enable(); }
        /// Writes the old displacement back if the site still holds this hook's; if
        /// something else replaced it since, leaves it alone, calls no
        /// P::observer::on_unpatch, and still succeeds. The thunk,
        /// if any, is kept and still jumps to the destination. errc::not_enabled if the hook
        /// is not enabled.
        [[nodiscard]] auto disable() -> std::expected<void, error> { return hook_.disable(); }
        [[nodiscard]] auto enabled() const -> bool { return hook_.enabled(); }
        /// Disables, leaving an empty hook. A thunk the site has ever branched to stays
        /// allocated (on ARM64, RV64 and ARM32, retargeted to the old target); one that never was
        /// (start_disabled without an enable) is freed.
        void reset() { hook_.reset(); }
        /// True unless the hook is empty (default-constructed, moved from or reset).
        explicit operator bool() const { return static_cast<bool>(hook_); }

      private:
        detail::basic_call_site_hook<P> hook_;
    };
} // namespace shng
