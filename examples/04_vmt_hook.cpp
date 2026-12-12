// VMT hooks: redirect virtual calls on chosen objects only.
//
// shng::vmt_hook::create copies the vtable of an object's class; it changes no object yet.
// apply(object) then points one object's vptr at the copy, and any number of objects of that
// class (up to vmt_hook::capacity) can be applied to the same copy. Entries of the copy are
// redirected one at a time with hook_method, which takes effect at once for every applied object
// and returns a shng::vm_hook whose original() is the method the entry held. No code is patched,
// so every object that is not applied, and every non-virtual call, keeps running the real
// methods. Use it to change the behaviour of particular instances (one window, one connection,
// some game entities) when you hold pointers to them, or when patching the method's code would
// affect every instance.
//
// Below, two of three monsters are made to take half damage. The third one, of the same class,
// is unaffected. Removing one object from the copy, or unhooking the method, puts things back.

#include <initializer_list>
#include <print>
#include <typeinfo>
#include <utility>

#include <shng.hpp>

// Under the MSVC ABI on x86 a virtual method is called with thiscall (the object pointer in ecx),
// so the free function standing in for one must match. clang-cl accepts __thiscall on a free
// function. MSVC accepts it only on members, so with MSVC the stand-in is __fastcall with an
// unused second parameter: fastcall also takes the object in ecx (the unused one is edx) and pops
// the stack the same way. Every other ABI passes the object pointer as an ordinary first argument.
#if defined(SHNG_ARCH_X86) && defined(_MSC_VER) && !defined(__clang__)
#    define EXAMPLE_THISCALL __fastcall
#    define EXAMPLE_EDX      , void *
#    define EXAMPLE_EDX_ARG  , nullptr
#elif defined(SHNG_ARCH_X86) && defined(_MSC_VER)
#    define EXAMPLE_THISCALL __thiscall
#    define EXAMPLE_EDX
#    define EXAMPLE_EDX_ARG
#else
#    define EXAMPLE_THISCALL
#    define EXAMPLE_EDX
#    define EXAMPLE_EDX_ARG
#endif

// A named namespace, not an anonymous one: with internal linkage the compiler can see every class
// derived from monster (none), and GCC then turns virtual calls into direct ones, which no vtable
// hook can see.
namespace example_vmt {
    // NOLINTNEXTLINE(misc-use-internal-linkage)
    class monster {
      public:
        explicit monster(int health) : health_(health) {}
        monster(const monster &)                     = delete;
        auto operator=(const monster &) -> monster & = delete;
        monster(monster &&)                          = delete;
        auto operator=(monster &&) -> monster &      = delete;

        // Virtual methods are numbered in declaration order, so take_damage is entry 0 and
        // health entry 1. The destructor is declared last because it takes one entry under the
        // MSVC ABI and two under the Itanium ABI, which would shift everything after it.
        virtual auto take_damage(int amount) -> int {
            health_ -= amount;
            return health_;
        }
        [[nodiscard]] virtual auto health() const -> int { return health_; }
        virtual ~monster() = default;

      private:
        int health_;
    };
} // namespace example_vmt

namespace {
    using example_vmt::monster;

    // The method's type as a free function: the object pointer comes first.
    using take_damage_fn = int EXAMPLE_THISCALL(monster *EXAMPLE_EDX, int);

    constexpr int k_take_damage_index = 0;

    // The replacement reaches the real method through this hook's original().
    shng::vm_hook<take_damage_fn> g_take_damage;

    auto EXAMPLE_THISCALL halved_damage(monster *self EXAMPLE_EDX, int amount) -> int {
        return g_take_damage.original()(self EXAMPLE_EDX_ARG, amount / 2);
    }

    // Calls through a volatile pointer: the compiler cannot know the object's dynamic type, so
    // it has to dispatch through the vptr, which is what the hook changes.
    auto hit(monster &target, int amount) -> int {
        monster *volatile p = &target;
        return p->take_damage(amount);
    }

    auto check(bool ok, const char *what) -> bool {
        if (!ok) {
            std::println(stderr, "FAILED: {}", what);
        }
        return ok;
    }
} // namespace

// std::println throws only when writing to the console fails.
// NOLINTNEXTLINE(bugprone-exception-escape)
auto main() -> int {
    monster boss {100};
    monster elite {100};
    monster minion {100};

    // Copy the class's vtable, found through boss. Nothing changes yet: no object uses the copy.
    auto vmt = shng::vmt_hook<>::create(&boss);
    if (!vmt) {
        std::println(stderr, "vmt_hook::create failed: {}", shng::to_string(vmt.error().code));
        return 1;
    }

    // Redirect entry 0 of the copy. The vm_hook holds its own reference to the copy, so it and
    // the vmt_hook can be destroyed in either order.
    auto method = vmt->hook_method<take_damage_fn>(k_take_damage_index, &halved_damage);
    if (!method) {
        std::println(stderr, "hook_method failed: {}", shng::to_string(method.error().code));
        return 1;
    }
    g_take_damage = std::move(*method);

    // Point boss and elite, and not minion, at the copy. An applied object must be removed (or
    // the vmt_hook reset or destroyed) before the object itself is destroyed, because removing
    // writes the object's vptr back. Here every monster is declared before vmt, so vmt goes
    // first even on an early return.
    for (monster *m : {&boss, &elite}) {
        if (auto r = vmt->apply(m); !r) {
            std::println(stderr, "vmt_hook::apply failed: {}", shng::to_string(r.error().code));
            return 1;
        }
    }

    bool ok = true;

    const int boss_hp   = hit(boss, 40);
    const int elite_hp  = hit(elite, 40);
    const int minion_hp = hit(minion, 40);
    std::println("hooked:   boss 100 -> {}, elite 100 -> {}, minion 100 -> {} hp",
                 boss_hp,
                 elite_hp,
                 minion_hp);
    ok = check(boss_hp == 80 && elite_hp == 80, "applied objects take half damage") && ok;
    ok = check(minion_hp == 60, "the minion takes full damage") && ok;

    // The copy keeps the type information in front of the entries, so RTTI still works on a
    // hooked object.
    monster *volatile seen = &boss;
    monster *const hooked  = seen;
    ok = check(typeid(*hooked) == typeid(monster), "typeid of the hooked object") && ok;

    // Take boss off the copy: its vptr points at the real vtable again. elite stays applied.
    vmt->remove(&boss);
    const int boss_removed  = hit(boss, 40);
    const int elite_applied = hit(elite, 40);
    std::println("removed:  boss 80 -> {}, elite 80 -> {} hp", boss_removed, elite_applied);
    ok = check(boss_removed == 40, "the boss takes full damage after remove") && ok;
    ok = check(elite_applied == 60, "elite still takes half damage") && ok;

    // Resetting the vm_hook puts the real method back in the copy's entry. elite still uses the
    // copy, so any other hooked entries would keep working, but take_damage is real again.
    g_take_damage.reset();
    const int elite_unhooked = hit(elite, 40);
    std::println("unhooked: elite 60 -> {} hp", elite_unhooked);
    ok = check(elite_unhooked == 20, "elite takes full damage after the method is unhooked") && ok;

    // Removes elite and frees the copy. Destroying vmt would do the same.
    vmt->reset();

    if (!ok) {
        return 1;
    }
    std::println("ok");
    return 0;
}
