// The dependency of got_dep_user_lib.cpp. Loaded only as that library's DT_NEEDED entry, under
// RTLD_LOCAL, so got_dep_value is not in the global scope.
extern "C" [[gnu::visibility("default")]] auto got_dep_value() -> int {
    return 21;
}
