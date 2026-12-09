// Watches every patch the library writes with a custom observer policy.
//
// An observer is told about each patch after it is written (address, the bytes it replaced, the
// bytes written, and which kind of hook wrote it) and about each unpatch after the original
// bytes are back. Use one to keep a registry of live patches (to list them, to tell another
// tool what was changed, to check for overlaps with patches from other code), or as a
// diagnostic log. It is plugged into a hook's policy pack with with_observer<>, and every hook
// created with that pack reports to it, whatever its kind.
//
// The observer runs on the thread that enables or disables the hook, after the write and once
// the other threads run again, so it may allocate, take locks and print.

#include <cstddef>
#include <cstdint>
#include <cstring>

#include <algorithm>
#include <print>
#include <span>
#include <utility>
#include <vector>

#include <shng/inline_hook.hpp>
#include <shng/options.hpp>
#include <shng/pointer_hook.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/policy/observer.hpp>

#ifdef _MSC_VER
#    define EXAMPLE_NOINLINE __declspec(noinline)
#elifdef __clang__
#    define EXAMPLE_NOINLINE [[gnu::noinline]]
#else
// GCC's noinline still lets it propagate constants into and out of the function; noipa stops
// every interprocedural assumption, so the compiled body stays a real, separate function.
#    define EXAMPLE_NOINLINE [[gnu::noipa]]
#endif

namespace {
    auto kind_name(shng::patch_kind kind) -> const char * {
        switch (kind) {
            case shng::patch_kind::inline_hook:
                return "inline_hook";
            case shng::patch_kind::mid_hook:
                return "mid_hook";
            case shng::patch_kind::vmt_slot:
                return "vmt_slot";
            case shng::patch_kind::pointer_slot:
                return "pointer_slot";
            case shng::patch_kind::import_slot:
                return "import_slot";
            case shng::patch_kind::export_slot:
                return "export_slot";
            case shng::patch_kind::call_site:
                return "call_site";
            case shng::patch_kind::breakpoint:
                return "breakpoint";
        }
        return "?";
    }

    void print_bytes(std::span<const std::uint8_t> bytes) {
        for (const std::uint8_t b : bytes) {
            std::print(" {:02x}", b);
        }
    }

    /// One patch that is currently in place.
    struct live_patch {
        std::uintptr_t            address;
        shng::patch_kind          kind;
        std::vector<std::uint8_t> original;
        std::vector<std::uint8_t> replacement;
    };

    /// An observer policy: two static functions with these signatures (see
    /// shng::observer::observer_policy). This one logs every call and keeps a registry of the
    /// patches in place.
    ///
    /// Hook destructors and move assignments are noexcept and disable the hook, which calls
    /// on_unpatch, so an exception escaping an observer would end the program. Printing and
    /// allocating can throw, so each callback catches and counts what it could not record.
    struct patch_registry {
        static inline std::vector<live_patch> live;
        static inline int                     dropped = 0;

        static void on_patch(std::uintptr_t                address,
                             std::span<const std::uint8_t> original,
                             std::span<const std::uint8_t> replacement,
                             shng::patch_kind              kind) noexcept {
            try {
                std::print("  patch   {:12} at {:#x}:", kind_name(kind), address);
                print_bytes(original);
                std::print("  ->");
                print_bytes(replacement);
                std::println();
                live.push_back({
                    .address     = address,
                    .kind        = kind,
                    .original    = {original.begin(), original.end()},
                    .replacement = {replacement.begin(), replacement.end()},
                });
            } catch (...) {
                ++dropped;
            }
        }

        static void on_unpatch(std::uintptr_t                address,
                               std::span<const std::uint8_t> restored,
                               shng::patch_kind              kind) noexcept {
            try {
                std::print("  unpatch {:12} at {:#x}: restored", kind_name(kind), address);
                print_bytes(restored);
                std::println();
            } catch (...) {
                ++dropped;
            }
            std::erase_if(live, [&](const live_patch &p) -> bool {
                return p.address == address && p.kind == kind;
            });
        }
    };

    static_assert(shng::observer::observer_policy<patch_registry>);

    // Every hook made with this pack reports to patch_registry; the other four policies stay
    // the defaults.
    using observed = shng::with_observer<shng::default_policies, patch_registry>;

    // An inline hook target. The volatile stores make the body long enough for the patch on
    // every architecture.
    volatile int g_sink;

    EXAMPLE_NOINLINE auto add(int a, int b) -> int {
        g_sink = a;
        g_sink = b;
        return a + b;
    }

    // Calling through a volatile pointer keeps the compiler from inlining or precomputing the
    // call.
    int (*volatile g_add)(int, int) = &add;

    auto add_hooked(int a, int b) -> int {
        return a * b;
    }

    // A pointer hook target: a callback slot the program calls through.
    auto twice(int x) -> int {
        return x * 2;
    }

    auto thrice(int x) -> int {
        return x * 3;
    }

    auto plus_one(int x) -> int {
        return x + 1;
    }

    // Not volatile: the hook writes this slot through its address, and the compiler has to
    // assume an outside write to a global whose address escaped.
    int (*g_callback)(int) = &twice;

    // Whether the bytes at `address` are `expected`. The registry's records are only useful if
    // they match memory, so the example checks that they do.
    auto memory_holds(std::uintptr_t address, std::span<const std::uint8_t> expected) -> bool {
        // Code and data pages are readable on every supported OS.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,performance-no-int-to-ptr)
        return std::memcmp(reinterpret_cast<const void *>(address),
                           expected.data(),
                           expected.size()) == 0;
    }

    auto fail(const char *what) -> int {
        std::println("FAILED: {}", what);
        return 1;
    }
} // namespace

// std::println throws only on a format string error, which is caught at compile time, or when
// writing to stdout fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    // The observer hears about writes, not about hooks: a hook created with start_disabled has
    // written nothing yet, so it reports only when enable() writes its patch.
    std::println("creating a disabled inline hook:");
    auto inline_h =
        shng::inline_hook<int(int, int), observed>::create(&add,
                                                           &add_hooked,
                                                           shng::options {.start_disabled = true});
    if (!inline_h) {
        return fail("inline hook");
    }
    std::println("registry: {} live patches", patch_registry::live.size());
    if (!patch_registry::live.empty()) {
        return fail("a disabled hook reported a patch");
    }

    std::println("enabling it, then creating a pointer hook:");
    if (!inline_h->enable()) {
        return fail("enable the inline hook");
    }
    auto pointer_h = shng::pointer_hook<int(int), observed>::create(&g_callback, &thrice);
    if (!pointer_h) {
        return fail("pointer hook");
    }
    if (g_add(3, 4) != 12 || g_callback(5) != 15) {
        return fail("the hooks are not active");
    }

    std::println("registry: {} live patches", patch_registry::live.size());
    if (patch_registry::live.size() != 2) {
        return fail("expected two live patches");
    }
    for (const live_patch &p : patch_registry::live) {
        if (!memory_holds(p.address, p.replacement)) {
            return fail("a recorded replacement is not what memory holds");
        }
    }
    const live_patch &code            = patch_registry::live.at(0);
    const live_patch &slot            = patch_registry::live.at(1);
    const auto        inline_original = inline_h->original_bytes();
    if (code.kind != shng::patch_kind::inline_hook ||
        !std::ranges::equal(code.original, inline_original)) {
        return fail("the inline hook's record does not match the hook");
    }
    // A pointer hook's patch is the slot itself: the bytes of the old and new pointer.
    if (slot.kind != shng::patch_kind::pointer_slot || slot.address != pointer_h->slot() ||
        slot.original.size() != sizeof(g_callback)) {
        return fail("the pointer hook's record does not match the hook");
    }

    const std::uintptr_t code_address = code.address;
    const std::vector    code_bytes   = code.original;
    std::println("resetting the inline hook:");
    inline_h->reset();
    if (!memory_holds(code_address, code_bytes) || patch_registry::live.size() != 1 ||
        g_add(3, 4) != 7) {
        return fail("the inline hook's original bytes are not back");
    }

    // An unpatch is reported only for bytes actually written back. A pointer, import, export
    // or call-site hook whose slot was replaced by someone else since leaves it alone on
    // disable, so on_patch is not always followed by on_unpatch, and a registry has to allow
    // for entries that outlive their hook.
    std::println("overwriting the hooked slot by hand, then resetting the pointer hook:");
    g_callback = &plus_one;
    pointer_h->reset();
    std::println("registry: {} live patch, no unpatch reported", patch_registry::live.size());
    if (patch_registry::live.size() != 1 || g_callback(5) != 6) {
        return fail("the replaced slot was touched or reported");
    }

    if (patch_registry::dropped != 0) {
        return fail("the observer could not record every event");
    }
    std::println("OK");
    return 0;
}
