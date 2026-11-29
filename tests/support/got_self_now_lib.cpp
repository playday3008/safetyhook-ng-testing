// Linked with BIND_NOW. got_self_value is defined in another file of this library with default
// visibility, so the call goes through the PLT and its GOT slot holds an address inside this
// library from load on.
extern "C" auto got_self_value() -> int;

extern "C" [[gnu::visibility("default")]] auto got_self_now_call() -> int {
    return got_self_value();
}
