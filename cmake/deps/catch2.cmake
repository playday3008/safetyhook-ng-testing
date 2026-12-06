include_guard(GLOBAL)
include(FetchContent)

FetchContent_Declare(Catch2
    GIT_REPOSITORY https://github.com/catchorg/Catch2.git
    GIT_TAG        v3.15.1
    GIT_SHALLOW    TRUE
    GIT_PROGRESS   TRUE
    EXCLUDE_FROM_ALL
)
# On ARM32 a software breakpoint hook's trap is SIGILL, whose action the library takes over.
# Catch2 installs its own SIGILL action around every test case and puts the previous one back
# afterwards, which would remove the library's after the first test case that hooks. The tests
# still fail on a crash without it; Catch2 only reports less.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm|armv[0-9]+[a-z]*)$")
    set(CATCH_CONFIG_NO_POSIX_SIGNALS ON CACHE BOOL "" FORCE)
endif()
FetchContent_MakeAvailable(Catch2)

# Promote Catch2 includes to SYSTEM to suppress warnings from its headers.
get_target_property(_c2_inc Catch2 INTERFACE_INCLUDE_DIRECTORIES)
set_target_properties(Catch2 PROPERTIES INTERFACE_INCLUDE_DIRECTORIES "")
target_include_directories(Catch2 SYSTEM INTERFACE ${_c2_inc})
