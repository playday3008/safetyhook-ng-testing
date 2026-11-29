target_sources(safetyhook-ng.tests PRIVATE
    "${CMAKE_CURRENT_LIST_DIR}/support/code_buffer.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_got_hook_linux.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_memory_policy_linux.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_os.cpp"
)
target_link_libraries(safetyhook-ng.tests PRIVATE ${CMAKE_DL_LIBS})

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    target_sources(safetyhook-ng.tests PRIVATE "${CMAKE_CURRENT_LIST_DIR}/test_threads_linux.cpp")
    # Every thread policy test in one process, so `ctest -R threads` selects all of them.
    add_test(NAME threads.linux COMMAND safetyhook-ng.tests "[threads]")
endif()

# Shared libraries that test_got_hook_linux.cpp dlopens. The binding flags override any
# toolchain default.
function(shng_got_test_library name)
    add_library(${name} SHARED ${ARGN})
    target_compile_options(${name} PRIVATE ${SHNG_WARNING_OPTIONS})
    set_target_properties(${name} PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
    )
endfunction()

# Lazy, no RELRO: its getppid slot points at its own PLT until the first call.
shng_got_test_library(safetyhook-ng.got_lazy "${CMAKE_CURRENT_LIST_DIR}/support/got_lazy_lib.cpp")
target_link_options(safetyhook-ng.got_lazy PRIVATE "LINKER:-z,lazy" "LINKER:-z,norelro")

# Lazy, importing from a private dependency: with both loaded RTLD_LOCAL, dlsym(RTLD_DEFAULT)
# cannot find the import.
shng_got_test_library(safetyhook-ng.got_dep "${CMAKE_CURRENT_LIST_DIR}/support/got_dep_lib.cpp")
shng_got_test_library(safetyhook-ng.got_dep_user
    "${CMAKE_CURRENT_LIST_DIR}/support/got_dep_user_lib.cpp")
target_link_libraries(safetyhook-ng.got_dep_user PRIVATE safetyhook-ng.got_dep)
target_link_options(safetyhook-ng.got_dep_user PRIVATE "LINKER:-z,lazy")

# BIND_NOW, calling its own export through the PLT: the bound slot points inside the module.
shng_got_test_library(safetyhook-ng.got_self_now
    "${CMAKE_CURRENT_LIST_DIR}/support/got_self_now_lib.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/support/got_self_now_value.cpp")
target_link_options(safetyhook-ng.got_self_now PRIVATE "LINKER:-z,now")

set(SHNG_GOT_TEST_LIBRARIES
    safetyhook-ng.got_lazy safetyhook-ng.got_dep safetyhook-ng.got_dep_user
    safetyhook-ng.got_self_now)

# A source property, so every test executable that compiles the file gets the paths.
set_property(SOURCE "${CMAKE_CURRENT_LIST_DIR}/test_got_hook_linux.cpp" APPEND PROPERTY
    COMPILE_DEFINITIONS
        "SHNG_TEST_GOT_LAZY_LIB=\"$<TARGET_FILE:safetyhook-ng.got_lazy>\""
        "SHNG_TEST_GOT_LAZY_NAME=\"$<TARGET_FILE_NAME:safetyhook-ng.got_lazy>\""
        "SHNG_TEST_GOT_DEP_NAME=\"$<TARGET_FILE_NAME:safetyhook-ng.got_dep>\""
        "SHNG_TEST_GOT_DEP_USER_LIB=\"$<TARGET_FILE:safetyhook-ng.got_dep_user>\""
        "SHNG_TEST_GOT_DEP_USER_NAME=\"$<TARGET_FILE_NAME:safetyhook-ng.got_dep_user>\""
        "SHNG_TEST_GOT_SELF_NOW_LIB=\"$<TARGET_FILE:safetyhook-ng.got_self_now>\""
        "SHNG_TEST_GOT_SELF_NOW_NAME=\"$<TARGET_FILE_NAME:safetyhook-ng.got_self_now>\""
)
add_dependencies(safetyhook-ng.tests ${SHNG_GOT_TEST_LIBRARIES})

# The GOT tests again in an executable linked with full RELRO, where the GOT is read-only.
add_executable(safetyhook-ng.tests-got-relro "${CMAKE_CURRENT_LIST_DIR}/test_got_hook_linux.cpp")
target_link_libraries(safetyhook-ng.tests-got-relro PRIVATE
    ${SHNG_INTERNAL_LIBRARY}
    Catch2::Catch2WithMain
    ${CMAKE_DL_LIBS}
)
target_compile_definitions(safetyhook-ng.tests-got-relro PRIVATE SHNG_TEST_FULL_RELRO)
target_compile_options(safetyhook-ng.tests-got-relro PRIVATE ${SHNG_WARNING_OPTIONS})
target_link_options(safetyhook-ng.tests-got-relro PRIVATE "LINKER:-z,now" "LINKER:-z,relro")
set_target_properties(safetyhook-ng.tests-got-relro PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
)
add_dependencies(safetyhook-ng.tests-got-relro ${SHNG_GOT_TEST_LIBRARIES})
add_test(NAME got.full_relro COMMAND safetyhook-ng.tests-got-relro "[got]")

# tests/shared.cmake copies the test sources into safetyhook-ng.tests-shared after this file runs.
function(shng_got_shared_dependency)
    if(TARGET safetyhook-ng.tests-shared)
        add_dependencies(safetyhook-ng.tests-shared ${SHNG_GOT_TEST_LIBRARIES})
        target_link_libraries(safetyhook-ng.tests-shared PRIVATE ${CMAKE_DL_LIBS})
    endif()
endfunction()
cmake_language(DEFER CALL shng_got_shared_dependency)
