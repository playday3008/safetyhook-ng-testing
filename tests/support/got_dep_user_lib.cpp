// Linked with lazy binding against got_dep_lib.cpp, so its GOT slot for got_dep_value points
// back into this library's PLT until got_dep_user_call runs for the first time.
extern "C" auto got_dep_value() -> int;

extern "C" [[gnu::visibility("default")]] auto got_dep_user_call() -> int {
    return got_dep_value();
}
