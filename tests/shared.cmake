# Shared-library checks: a consumer that installs one inline, one mid and one pointer hook, and
# the unit tests that use only the public API, both linked against the shared library. The
# excluded tests reach into src/ for symbols the library does not export; they still run in
# safetyhook-ng.tests, against the static copy. src/ is not on the include path here, so a public
# test that starts using an internal header fails to build instead of silently testing the static
# copy.
get_target_property(shng_shared_test_sources safetyhook-ng.tests SOURCES)
list(FILTER shng_shared_test_sources EXCLUDE REGEX
    "(^|/)(test_arm32_stubs|test_breakpoint_plan|test_breakpoint_registry|test_arm64_inline|test_arm64_relocate|test_arm64_stubs|test_decode|test_heap|test_memory_policy_freebsd|test_memory_policy_linux|test_os|test_rv64_inline_plan|test_rv64_relocate|test_rv64_stubs|test_vmmap_freebsd|test_x86_relocate|test_x86_stubs)\\.cpp$")

add_executable(safetyhook-ng.tests-shared ${shng_shared_test_sources})
target_link_libraries(safetyhook-ng.tests-shared PRIVATE
    safetyhook-ng
    Catch2::Catch2WithMain
)
target_include_directories(safetyhook-ng.tests-shared PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_options(safetyhook-ng.tests-shared PRIVATE ${SHNG_WARNING_OPTIONS})
set_target_properties(safetyhook-ng.tests-shared PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
)
if(WIN32)
    add_dependencies(safetyhook-ng.tests-shared safetyhook-ng.pe_export safetyhook-ng.pe_import)
    if(TARGET safetyhook-ng.trap_unload)
        add_dependencies(safetyhook-ng.tests-shared safetyhook-ng.trap_unload)
    endif()
endif()
catch_discover_tests(safetyhook-ng.tests-shared DISCOVERY_MODE PRE_TEST TEST_PREFIX "shared."
    PROPERTIES TIMEOUT ${SHNG_TEST_TIMEOUT}
)

add_test(NAME shared.isolated.alloc_free_no_heap COMMAND safetyhook-ng.tests-shared "[isolated_alloc]")
add_test(NAME shared.isolated.vtable_block COMMAND safetyhook-ng.tests-shared "[isolated_vmt]")
if(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^riscv64$")
    add_test(NAME shared.isolated.mid_hook_box COMMAND safetyhook-ng.tests-shared "[isolated_mid]")
endif()
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    add_executable(safetyhook-ng.shared-consumer consumer/shared_consumer.cpp)
    target_link_libraries(safetyhook-ng.shared-consumer PRIVATE safetyhook-ng)
    target_compile_options(safetyhook-ng.shared-consumer PRIVATE ${SHNG_WARNING_OPTIONS})
    set_target_properties(safetyhook-ng.shared-consumer PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
    )
    add_test(NAME shared_consumer COMMAND safetyhook-ng.shared-consumer)
endif()

# Windows finds a DLL next to the executable, and the library is built into bin/, not tests/.
if(WIN32)
    foreach(exe IN ITEMS safetyhook-ng.tests-shared safetyhook-ng.shared-consumer
                         safetyhook-ng.noexcept-consumer)
        if(TARGET ${exe})
            add_custom_command(TARGET ${exe} POST_BUILD
                COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                        "$<TARGET_RUNTIME_DLLS:${exe}>" "$<TARGET_FILE_DIR:${exe}>"
                COMMAND_EXPAND_LISTS
            )
        endif()
    endforeach()
endif()
