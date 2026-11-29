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

# dlopened by test_got_hook_linux.cpp. Lazy binding and no RELRO override any toolchain default,
# so its getppid slot still points at its own PLT until the first call.
add_library(safetyhook-ng.got_lazy SHARED "${CMAKE_CURRENT_LIST_DIR}/support/got_lazy_lib.cpp")
target_compile_options(safetyhook-ng.got_lazy PRIVATE ${SHNG_WARNING_OPTIONS})
target_link_options(safetyhook-ng.got_lazy PRIVATE "LINKER:-z,lazy" "LINKER:-z,norelro")
set_target_properties(safetyhook-ng.got_lazy PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)
# A source property, so every test executable that compiles the file gets the paths.
set_property(SOURCE "${CMAKE_CURRENT_LIST_DIR}/test_got_hook_linux.cpp" APPEND PROPERTY
    COMPILE_DEFINITIONS
        "SHNG_TEST_GOT_LAZY_LIB=\"$<TARGET_FILE:safetyhook-ng.got_lazy>\""
        "SHNG_TEST_GOT_LAZY_NAME=\"$<TARGET_FILE_NAME:safetyhook-ng.got_lazy>\""
)
add_dependencies(safetyhook-ng.tests safetyhook-ng.got_lazy)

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
add_dependencies(safetyhook-ng.tests-got-relro safetyhook-ng.got_lazy)
add_test(NAME got.full_relro COMMAND safetyhook-ng.tests-got-relro "[got]")

# tests/shared.cmake copies the test sources into safetyhook-ng.tests-shared after this file runs.
function(shng_got_lazy_shared_dependency)
    if(TARGET safetyhook-ng.tests-shared)
        add_dependencies(safetyhook-ng.tests-shared safetyhook-ng.got_lazy)
        target_link_libraries(safetyhook-ng.tests-shared PRIVATE ${CMAKE_DL_LIBS})
    endif()
endfunction()
cmake_language(DEFER CALL shng_got_lazy_shared_dependency)
