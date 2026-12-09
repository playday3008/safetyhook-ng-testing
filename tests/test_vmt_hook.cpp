#include <cstddef>
#include <cstdint>
#include <cstring>

#include <array>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>
#include <shng/error.hpp>
#include <shng/heap.hpp>
#include <shng/policy/default_policies.hpp>
#include <shng/vmt_hook.hpp>

#include "support/counting_heap.hpp"

// Virtual functions use thiscall on x86 under the MSVC ABI; free functions standing in for them
// have to match.
#if defined(SHNG_ARCH_X86) && defined(_MSC_VER) && !defined(__clang__)
// cl accepts thiscall only on member functions. fastcall takes `this` in ecx as thiscall does and
// pops the stack the same way, so a fastcall function with an unused edx parameter stands in.
#    define SHNG_TEST_THISCALL __fastcall
#    define SHNG_TEST_EDX      , void *
#    define SHNG_TEST_EDX_ARG  , nullptr
#elif defined(SHNG_ARCH_X86) && defined(_MSC_VER)
#    define SHNG_TEST_THISCALL __thiscall
#    define SHNG_TEST_EDX
#    define SHNG_TEST_EDX_ARG
#else
#    define SHNG_TEST_THISCALL
#    define SHNG_TEST_EDX
#    define SHNG_TEST_EDX_ARG
#endif

// External linkage, so the compiler cannot treat the class hierarchy as closed and
// devirtualize the calls these tests make through hooked objects.
namespace shng_test_vmt {
    struct base {
        base()                                    = default;
        base(const base &)                        = delete;
        auto operator=(const base &) -> base &    = delete;
        base(base &&)                             = delete;
        auto         operator=(base &&) -> base & = delete;
        virtual auto f(int x) -> int { return x + value; }
        virtual auto g(int x) -> int { return x * value; }
        virtual ~base() = default;

        int value = 5;
    };

    /// Same layout as base, different vtable.
    struct derived : base {
        auto f(int x) -> int override { return x - value; }
    };
} // namespace shng_test_vmt

namespace {
    using namespace shng;
    using shng_test_vmt::base;
    using shng_test_vmt::derived;

    using method = int SHNG_TEST_THISCALL(base *SHNG_TEST_EDX, int);

    vm_hook<method> g_f;
    vm_hook<method> g_g;

    auto SHNG_TEST_THISCALL hooked_f(base *self SHNG_TEST_EDX, int x) -> int {
        return g_f.original()(self SHNG_TEST_EDX_ARG, x) * 100;
    }

    auto SHNG_TEST_THISCALL hooked_g(base *self SHNG_TEST_EDX, int x) -> int {
        return -g_g.original()(self SHNG_TEST_EDX_ARG, x);
    }

    auto SHNG_TEST_THISCALL fixed_f(base * /*self*/ SHNG_TEST_EDX, int x) -> int {
        return x - 1000;
    }

    /// Calls through a volatile pointer, so the compiler cannot devirtualize.
    auto call_f(base &obj, int x) -> int {
        base *volatile p = &obj;
        return p->f(x);
    }

    auto call_g(base &obj, int x) -> int {
        base *volatile p = &obj;
        return p->g(x);
    }

    auto vptr_of(const void *object) -> void * {
        void *v = nullptr;
        std::memcpy(&v, object, sizeof(v));
        return v;
    }

    void set_vptr(void *object, void *v) {
        std::memcpy(object, &v, sizeof(v));
    }

    template<class F>
    auto code_word(F *fn) -> void * {
        return reinterpret_cast<void *>(reinterpret_cast<std::uintptr_t>(fn));
    }

    auto word_bytes(void *v) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(sizeof(v));
        std::memcpy(out.data(), &v, sizeof(v));
        return out;
    }

    auto to_vector(std::span<const std::uint8_t> s) -> std::vector<std::uint8_t> {
        return {s.begin(), s.end()};
    }

    struct recording_observer {
        static inline int                       patches {};
        static inline int                       unpatches {};
        static inline patch_kind                kind {};
        static inline std::uintptr_t            address {};
        static inline std::vector<std::uint8_t> original;
        static inline std::vector<std::uint8_t> replacement;
        static inline std::vector<std::uint8_t> restored;

        static void on_patch(std::uintptr_t                a,
                             std::span<const std::uint8_t> before,
                             std::span<const std::uint8_t> after,
                             patch_kind                    k) {
            ++patches;
            address     = a;
            kind        = k;
            original    = to_vector(before);
            replacement = to_vector(after);
        }

        static void
            on_unpatch(std::uintptr_t a, std::span<const std::uint8_t> bytes, patch_kind k) {
            ++unpatches;
            address  = a;
            kind     = k;
            restored = to_vector(bytes);
        }
    };

    /// Stand-ins for virtual functions in hand-built vtables.
    auto SHNG_TEST_THISCALL fake_a(base * /*self*/ SHNG_TEST_EDX, int x) -> int {
        return x + 1;
    }

    auto SHNG_TEST_THISCALL fake_b(base * /*self*/ SHNG_TEST_EDX, int x) -> int {
        return x + 2;
    }

    int g_data_a = 1;
    int g_data_b = 2;

    /// Room before the address point for either ABI's prefix.
    constexpr std::size_t k_front = 2;

    /// An object whose vptr points `k_front` slots into `table`.
    template<std::size_t N>
    struct fake_object {
        explicit fake_object(std::array<void *, N> &table) : vptr(table.data() + k_front) {}

        void **vptr;
    };
} // namespace

TEST_CASE("vmt hook redirects a virtual call", "[vmt]") {
    base obj;
    auto vmt = vmt_hook<>::create(&obj);
    REQUIRE(vmt.has_value());
    auto h = vmt->hook_method<method>(0, &hooked_f);
    REQUIRE(h.has_value());
    g_f = std::move(*h);

    CHECK(call_f(obj, 1) == 6);
    REQUIRE(vmt->apply(&obj).has_value());
    CHECK(call_f(obj, 1) == 600);
    CHECK(g_f.original()(&obj SHNG_TEST_EDX_ARG, 1) == 6);
    CHECK(call_g(obj, 2) == 10);
    g_f.reset();
}

TEST_CASE("vm_hook reset restores the slot in an applied copy", "[vmt]") {
    base obj;
    auto vmt = vmt_hook<>::create(&obj);
    REQUIRE(vmt.has_value());
    REQUIRE(vmt->apply(&obj).has_value());
    auto f = vmt->hook_method<method>(0, &hooked_f);
    auto g = vmt->hook_method<method>(1, &hooked_g);
    REQUIRE(f.has_value());
    REQUIRE(g.has_value());
    g_f = std::move(*f);
    g_g = std::move(*g);

    CHECK(call_f(obj, 1) == 600);
    CHECK(call_g(obj, 2) == -10);
    g_f.reset();
    CHECK(!g_f);
    CHECK(call_f(obj, 1) == 6);
    CHECK(call_g(obj, 2) == -10);
    g_g.reset();
    CHECK(call_g(obj, 2) == 10);
}

TEST_CASE("remove restores vptr", "[vmt]") {
    base        obj;
    void *const original = vptr_of(&obj);
    auto        vmt      = vmt_hook<>::create(&obj);
    REQUIRE(vmt.has_value());
    auto h = vmt->hook_method<method>(0, &fixed_f);
    REQUIRE(h.has_value());
    REQUIRE(vmt->apply(&obj).has_value());
    CHECK(vptr_of(&obj) != original);
    CHECK(call_f(obj, 1) == -999);

    vmt->remove(&obj);
    CHECK(vptr_of(&obj) == original);
    CHECK(call_f(obj, 1) == 6);

    // Removed objects can be applied again.
    REQUIRE(vmt->apply(&obj).has_value());
    CHECK(call_f(obj, 1) == -999);
}

TEST_CASE("vm_hook outlives vmt_hook", "[vmt]") {
    base            obj;
    void *const     original = vptr_of(&obj);
    vm_hook<method> h;
    {
        auto vmt = vmt_hook<>::create(&obj);
        REQUIRE(vmt.has_value());
        auto m = vmt->hook_method<method>(0, &fixed_f);
        REQUIRE(m.has_value());
        h = std::move(*m);
        REQUIRE(vmt->apply(&obj).has_value());
        CHECK(call_f(obj, 1) == -999);
    }
    CHECK(vptr_of(&obj) == original);
    REQUIRE(static_cast<bool>(h));
    CHECK(h.original()(&obj SHNG_TEST_EDX_ARG, 1) == 6);
    h.reset();
    CHECK(!h);
}

TEST_CASE("vmt hook destructor removes every applied object", "[vmt]") {
    std::array<base, 3> objs {};
    void *const         original = vptr_of(objs.data());
    {
        auto vmt = vmt_hook<>::create(objs.data());
        REQUIRE(vmt.has_value());
        auto h = vmt->hook_method<method>(0, &fixed_f);
        REQUIRE(h.has_value());
        for (base &o : objs) {
            REQUIRE(vmt->apply(&o).has_value());
        }
        for (base &o : objs) {
            CHECK(call_f(o, 1) == -999);
        }
    }
    for (base &o : objs) {
        CHECK(vptr_of(&o) == original);
        CHECK(call_f(o, 1) == 6);
    }
}

TEST_CASE("vmt hook applies to at most 16 objects", "[vmt]") {
    STATIC_REQUIRE(vmt_hook<>::capacity == 16);
    std::array<base, 17> objs {};
    void *const          original = vptr_of(objs.data());
    auto                 vmt      = vmt_hook<>::create(objs.data());
    REQUIRE(vmt.has_value());
    for (std::size_t i = 0; i < 16; ++i) {
        REQUIRE(vmt->apply(&objs.at(i)).has_value());
    }
    const auto full = vmt->apply(&objs.at(16));
    REQUIRE(!full.has_value());
    CHECK(full.error().code == errc::invalid_argument);
    CHECK(vptr_of(&objs.at(16)) == original);

    vmt->remove(&objs.at(3));
    CHECK(vmt->apply(&objs.at(16)).has_value());
}

TEST_CASE("apply rejects bad objects", "[vmt]") {
    base obj;
    auto vmt = vmt_hook<>::create(&obj);
    REQUIRE(vmt.has_value());

    const auto null = vmt->apply(nullptr);
    REQUIRE(!null.has_value());
    CHECK(null.error().code == errc::invalid_argument);

    REQUIRE(vmt->apply(&obj).has_value());
    const auto twice = vmt->apply(&obj);
    REQUIRE(!twice.has_value());
    CHECK(twice.error().code == errc::already_enabled);

    // An object of another class does not take the copy.
    derived     other;
    void *const other_vptr = vptr_of(&other);
    const auto  foreign    = vmt->apply(&other);
    REQUIRE(!foreign.has_value());
    CHECK(foreign.error().code == errc::invalid_argument);
    CHECK(vptr_of(&other) == other_vptr);

    vmt_hook<> empty;
    CHECK(!empty);
    const auto none = empty.apply(&obj);
    REQUIRE(!none.has_value());
    CHECK(none.error().code == errc::invalid_argument);
}

TEST_CASE("remove leaves an object that no longer points at the copy", "[vmt]") {
    base        obj;
    derived     other;
    void *const original   = vptr_of(&obj);
    void *const other_vptr = vptr_of(&other);
    {
        auto vmt = vmt_hook<>::create(&obj);
        REQUIRE(vmt.has_value());
        REQUIRE(vmt->apply(&obj).has_value());
        set_vptr(&obj, other_vptr);
        vmt->remove(&obj);
        CHECK(vptr_of(&obj) == other_vptr);

        // Same when the vmt_hook is destroyed instead.
        set_vptr(&obj, original);
        REQUIRE(vmt->apply(&obj).has_value());
        set_vptr(&obj, other_vptr);
    }
    CHECK(vptr_of(&obj) == other_vptr);
    set_vptr(&obj, original);
}

TEST_CASE("hook_method rejects bad arguments", "[vmt]") {
    base obj;
    auto vmt = vmt_hook<>::create(&obj);
    REQUIRE(vmt.has_value());

    for (const std::size_t index : {std::size_t {4096}, SIZE_MAX}) {
        const auto h = vmt->hook_method<method>(index, &fixed_f);
        REQUIRE(!h.has_value());
        CHECK(h.error().code == errc::invalid_argument);
    }
    const auto null = vmt->hook_method<method>(0, nullptr);
    REQUIRE(!null.has_value());
    CHECK(null.error().code == errc::invalid_argument);

    vmt_hook<> empty;
    const auto none = empty.hook_method<method>(0, &fixed_f);
    REQUIRE(!none.has_value());
    CHECK(none.error().code == errc::invalid_argument);
}

TEST_CASE("vmt hook create rejects a null object or vptr", "[vmt]") {
    const auto null = vmt_hook<>::create(nullptr);
    REQUIRE(!null.has_value());
    CHECK(null.error().code == errc::invalid_argument);

    void      *no_vptr = nullptr;
    const auto empty   = vmt_hook<>::create(static_cast<void *>(&no_vptr));
    REQUIRE(!empty.has_value());
    CHECK(empty.error().code == errc::invalid_argument);
}

TEST_CASE("vtable copy stops at the first non-executable entry", "[vmt]") {
    static std::array<void *, 7> table {&g_data_a,
                                        &g_data_b,
                                        code_word(&fake_a),
                                        code_word(&fake_b),
                                        &g_data_a,
                                        code_word(&fake_a),
                                        nullptr};
    fake_object<7>               obj {table};
    void **const                 original = obj.vptr;

    auto vmt = vmt_hook<>::create(&obj);
    REQUIRE(vmt.has_value());
    CHECK(vmt->hook_method<method>(1, &fixed_f).has_value());
    const auto past = vmt->hook_method<method>(2, &fixed_f);
    REQUIRE(!past.has_value());
    CHECK(past.error().code == errc::invalid_argument);

    REQUIRE(vmt->apply(&obj).has_value());
    CHECK(obj.vptr != original);
    CHECK(obj.vptr[0] == code_word(&fake_a));
    CHECK(obj.vptr[1] == code_word(&fake_b));
    // The prefix is copied, so RTTI lookups through the copy see the original's data.
    CHECK(obj.vptr[-1] == &g_data_b);
#if !defined(_MSC_VER)
    CHECK(obj.vptr[-2] == &g_data_a);
#endif
    // The hook above was reset with its temporary; the original table is never written.
    CHECK(table[3] == code_word(&fake_b));
    vmt->remove(&obj);
    CHECK(obj.vptr == original);
}

TEST_CASE("vtable copy stops at a null entry", "[vmt]") {
    static std::array<void *, 5> table {nullptr,
                                        nullptr,
                                        code_word(&fake_a),
                                        nullptr,
                                        code_word(&fake_b)};
    fake_object<5>               obj {table};
    auto                         vmt = vmt_hook<>::create(&obj);
    REQUIRE(vmt.has_value());
    CHECK(vmt->hook_method<method>(0, &fixed_f).has_value());
    CHECK(!vmt->hook_method<method>(1, &fixed_f).has_value());
}

TEST_CASE("vtable with no executable entry is rejected", "[vmt]") {
    static std::array<void *, 4> table {nullptr, nullptr, &g_data_a, code_word(&fake_a)};
    fake_object<4>               obj {table};
    const auto                   vmt = vmt_hook<>::create(&obj);
    REQUIRE(!vmt.has_value());
    CHECK(vmt.error().code == errc::invalid_argument);
}

TEST_CASE("vtable copy is capped at 4096 entries", "[vmt]") {
    static std::array<void *, 4200> table {};
    for (std::size_t i = k_front; i < table.size(); ++i) {
        table.at(i) = code_word(&fake_a);
    }
    fake_object<4200> obj {table};
    auto              vmt = vmt_hook<>::create(&obj);
    REQUIRE(vmt.has_value());
    CHECK(vmt->hook_method<method>(4095, &fixed_f).has_value());
    CHECK(!vmt->hook_method<method>(4096, &fixed_f).has_value());
}

TEST_CASE("observer sees the vptr swap as vmt_slot", "[vmt]") {
    using P                       = with_observer<default_policies, recording_observer>;
    recording_observer::patches   = 0;
    recording_observer::unpatches = 0;

    base        obj;
    void *const original = vptr_of(&obj);
    auto        vmt      = vmt_hook<P>::create(&obj);
    REQUIRE(vmt.has_value());
    auto h = vmt->hook_method<method>(0, &fixed_f);
    REQUIRE(h.has_value());
    CHECK(recording_observer::patches == 0);

    REQUIRE(vmt->apply(&obj).has_value());
    CHECK(recording_observer::patches == 1);
    CHECK(recording_observer::kind == patch_kind::vmt_slot);
    CHECK(recording_observer::address == reinterpret_cast<std::uintptr_t>(&obj));
    CHECK(recording_observer::original == word_bytes(original));
    CHECK(recording_observer::replacement == word_bytes(vptr_of(&obj)));

    vmt->remove(&obj);
    CHECK(recording_observer::unpatches == 1);
    CHECK(recording_observer::kind == patch_kind::vmt_slot);
    CHECK(recording_observer::address == reinterpret_cast<std::uintptr_t>(&obj));
    CHECK(recording_observer::restored == word_bytes(original));

    // Nothing to restore, nothing reported.
    vmt->remove(&obj);
    CHECK(recording_observer::unpatches == 1);
}

TEST_CASE("vmt and vm hooks move", "[vmt]") {
    STATIC_REQUIRE(!std::is_copy_constructible_v<vmt_hook<>>);
    STATIC_REQUIRE(!std::is_copy_constructible_v<vm_hook<method>>);
    STATIC_REQUIRE(std::is_same_v<decltype(std::declval<vm_hook<method> &>().original()),
                                  int(SHNG_TEST_THISCALL *)(base * SHNG_TEST_EDX, int)>);

    base        obj;
    void *const original = vptr_of(&obj);
    auto        made     = vmt_hook<>::create(&obj);
    REQUIRE(made.has_value());
    vmt_hook<> vmt = std::move(*made);
    CHECK(!*made);
    REQUIRE(vmt.apply(&obj).has_value());

    auto h = vmt.hook_method<method>(0, &fixed_f);
    REQUIRE(h.has_value());
    vm_hook<method> moved = std::move(*h);
    CHECK(!*h);
    CHECK(call_f(obj, 1) == -999);

    vmt_hook<> other;
    other = std::move(vmt);
    CHECK(!vmt);
    other = vmt_hook<> {};
    CHECK(vptr_of(&obj) == original);
    CHECK(moved.original()(&obj SHNG_TEST_EDX_ARG, 1) == 6);
}

TEST_CASE("vtable copy is freed with its last reference", "[.isolated_vmt]") {
    using test::counting_heap;
    REQUIRE(set_heap(counting_heap::make()).has_value());
    auto outstanding = [] {
        return counting_heap::allocations.load() - counting_heap::deallocations.load();
    };
    const auto baseline = outstanding();

    base            obj;
    vm_hook<method> h;
    {
        auto vmt = vmt_hook<>::create(&obj);
        REQUIRE(vmt.has_value());
        CHECK(outstanding() == baseline + 1);
        auto m = vmt->hook_method<method>(0, &fixed_f);
        REQUIRE(m.has_value());
        h = std::move(*m);
    }
    CHECK(outstanding() == baseline + 1);
    h.reset();
    CHECK(outstanding() == baseline);

    {
        auto vmt = vmt_hook<>::create(&obj);
        REQUIRE(vmt.has_value());
    }
    CHECK(outstanding() == baseline);
}
