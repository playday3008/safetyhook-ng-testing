// Pointer hooks: replacing a function pointer stored in memory.
//
// Much code does not call a function directly but through a pointer it keeps somewhere: a
// registered callback, an entry of a table of operations, a slot in an import table. A pointer
// hook swaps that stored pointer for yours and remembers the old one as original(). No code is
// rewritten and nothing is allocated, so it is the lightest hook there is. Use it when the
// calls you want go through a pointer you can find; only those calls are affected, while code
// that calls the function directly still reaches it.
//
// The slot may also be in read-only memory (a vtable, a relocated import table): the hook makes
// its page writable for the swap and puts the protection back afterwards. When you know the
// slot only by its address (found by scanning, or module base plus an offset), pass it as a
// void * to the other create overload.
#include <cstdio>

#include <expected>
#include <print>
#include <string_view>
#include <utility>

#include <shng/error.hpp>
#include <shng/pointer_hook.hpp>

// See 01_inline_hook for why these functions are built this way. Here it is the code that
// loads and calls the stored pointer that must stay out of line, so the pointer is read when
// it is called and not assumed from its initial value.
#ifdef _MSC_VER
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE __declspec(noinline)
#elifdef __clang__
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE [[gnu::noinline]]
#else
// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#    define EXAMPLE_NOINLINE [[gnu::noipa]]
#endif

namespace {
    volatile int g_sink;

    // A program that reports events through one global callback.
    using log_fn = int (*)(int level);

    EXAMPLE_NOINLINE auto log_to_console(int level) -> int {
        g_sink = level;
        return 100 + level;
    }

    log_fn g_logger = &log_to_console;

    EXAMPLE_NOINLINE auto report(int level) -> int {
        return g_logger(level);
    }

    // The same program keeps a table of operations, the C way of doing interfaces.
    struct codec_ops {
        int (*encode)(int value);
        int (*decode)(int value);
    };

    EXAMPLE_NOINLINE auto encode_shift(int value) -> int {
        g_sink = value;
        return value + 13;
    }

    EXAMPLE_NOINLINE auto decode_shift(int value) -> int {
        g_sink = -value;
        return value - 13;
    }

    codec_ops g_codec {.encode = &encode_shift, .decode = &decode_shift};

    EXAMPLE_NOINLINE auto encode(int value) -> int {
        return g_codec.encode(value);
    }

    // The hooks are global so the destinations can reach original().
    shng::pointer_hook<int(int)> g_logger_hook;
    shng::pointer_hook<int(int)> g_encode_hook;

    // Drops messages below level 2 and passes the rest on.
    auto quiet_logger(int level) -> int {
        if (level < 2) {
            return 0;
        }
        return g_logger_hook.original()(level);
    }

    int g_encoded = 0;

    // Counts the values going through the codec, then encodes them as before.
    auto counting_encode(int value) -> int {
        ++g_encoded;
        return g_encode_hook.original()(value);
    }

    int g_failures = 0;

    void check(bool ok, std::string_view what) {
        if (!ok) {
            std::println(stderr, "MISMATCH {}", what);
            ++g_failures;
        }
    }

    void check(const std::expected<void, shng::error> &r, std::string_view what) {
        if (!r) {
            std::println(stderr, "FAILED {}: {}", what, shng::to_string(r.error().code));
            ++g_failures;
        }
    }

    void global_callback() {
        // create takes the address of the slot, not the function it points to.
        //
        // The hook is created disabled: quiet_logger reads original() from g_logger_hook, which
        // is empty until the move below, so a thread calling report() in between would call a
        // null pointer. Store the hook first, then enable it.
        auto h = shng::pointer_hook<int(int)>::create(&g_logger,
                                                      &quiet_logger,
                                                      {.start_disabled = true});
        if (!h) {
            std::println(stderr, "hook failed: {}", shng::to_string(h.error().code));
            ++g_failures;
            return;
        }
        g_logger_hook = std::move(*h);
        check(g_logger == &log_to_console, "the slot untouched while disabled");
        check(g_logger_hook.enable(), "first enable");
        check(g_logger == &quiet_logger, "the slot holds the destination");
        check(g_logger_hook.original() == &log_to_console, "original() is the old pointer");
        check(report(1) == 0, "level 1 dropped");
        check(report(3) == 103, "level 3 passed through");
        // A direct call does not read the slot, so the hook never sees it.
        check(log_to_console(1) == 101, "a direct call is not hooked");
        std::println("report(1) = {}, report(3) = {} while hooked", report(1), report(3));

        check(g_logger_hook.disable(), "disable");
        check(report(1) == 101, "level 1 while disabled");
        check(g_logger_hook.enable(), "enable");
        check(report(1) == 0, "level 1 re-enabled");

        // reset() writes the original pointer back.
        g_logger_hook.reset();
        check(g_logger == &log_to_console, "the slot restored");
        std::println("report(1) = {} after reset", report(1));
    }

    void table_entry() {
        // Hooking one entry leaves the others alone. Created disabled for the same reason as
        // above.
        auto h = shng::pointer_hook<int(int)>::create(&g_codec.encode,
                                                      &counting_encode,
                                                      {.start_disabled = true});
        if (!h) {
            std::println(stderr, "hook failed: {}", shng::to_string(h.error().code));
            ++g_failures;
            return;
        }
        g_encode_hook = std::move(*h);
        check(g_encode_hook.enable(), "first enable");
        const int value = encode(7);
        check(value == 20, "encode result unchanged");
        check(g_codec.decode(value) == 7, "decode untouched");
        check(g_encoded == 1, "encode counted");
        std::println("encode(7) = {}, {} value(s) counted", value, g_encoded);

        // If the program itself stores another pointer in the slot while the hook is enabled,
        // the hook no longer owns the slot: disabling leaves the program's pointer in place
        // rather than overwriting it with a stale original, and still succeeds.
        g_codec.encode = &decode_shift;
        check(g_encode_hook.disable(), "disable after the program replaced the slot");
        check(g_codec.encode == &decode_shift, "the program's pointer kept");

        // For the same reason enable() refuses while the slot holds something other than
        // original(): it would throw away the program's pointer.
        const auto again = g_encode_hook.enable();
        check(!again && again.error().code == shng::errc::invalid_argument,
              "enable over the program's pointer: want invalid_argument");
        check(g_codec.encode == &decode_shift, "the program's pointer still kept");
        std::println("enable over a replaced slot: {}",
                     again ? "succeeded" : shng::to_string(again.error().code));

        // Once the slot holds original() again, the hook can take it back.
        g_codec.encode = &encode_shift;
        check(g_encode_hook.enable(), "enable after the slot was restored");
        check(g_codec.encode == &counting_encode, "the slot hooked again");
        g_encode_hook.reset();
        check(g_codec.encode == &encode_shift, "the slot restored");
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    global_callback();
    table_entry();
    if (g_failures != 0) {
        std::println(stderr, "{} check(s) failed", g_failures);
        return 1;
    }
    std::println("ok");
    return 0;
}
