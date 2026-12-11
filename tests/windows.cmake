target_sources(safetyhook-ng.tests PRIVATE
    test_alloc_windows_h.cpp
    test_os.cpp
    test_pe_hooks_windows.cpp
    test_memory_policy_windows.cpp
    support/code_buffer.cpp
    support/describe.cpp
)
target_sources(safetyhook-ng.tests PRIVATE test_threads_windows.cpp)
# Only the x86 and x64 win_trap has a vectored handler to remove, so only there does
# test_threads_windows.cpp load and unload this DLL.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    # Next to the test executable so LoadLibrary finds it in the application directory.
    add_library(safetyhook-ng.trap_unload SHARED support/trap_unload_dll.cpp)
    target_link_libraries(safetyhook-ng.trap_unload PRIVATE ${SHNG_INTERNAL_LIBRARY})
    target_compile_options(safetyhook-ng.trap_unload PRIVATE ${SHNG_WARNING_OPTIONS})
    set_target_properties(safetyhook-ng.trap_unload PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
    )
    add_dependencies(safetyhook-ng.tests safetyhook-ng.trap_unload)
endif()

# Loaded by test_pe_hooks_windows.cpp at run time, never linked, so the shared test executable
# can use them too. pe_export has a by-name export, a NONAME ordinal export and a forwarder;
# pe_import links pe_export's import library to get an import by ordinal.
add_library(safetyhook-ng.pe_export SHARED support/pe_export_dll.cpp support/pe_export_dll.def)
add_library(safetyhook-ng.pe_import SHARED support/pe_import_dll.cpp)
target_link_libraries(safetyhook-ng.pe_import PRIVATE safetyhook-ng.pe_export)
foreach(dll IN ITEMS pe_export pe_import)
    target_compile_options(safetyhook-ng.${dll} PRIVATE ${SHNG_WARNING_OPTIONS})
    set_target_properties(safetyhook-ng.${dll} PROPERTIES
        OUTPUT_NAME shng_${dll}
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
    )
    add_dependencies(safetyhook-ng.tests safetyhook-ng.${dll})
endforeach()

# 120 s TIMEOUT on every thread test, so a deadlocked freeze fails instead of hanging ctest. The
# tests are discovered at test time; this include has to run after the one catch_discover_tests
# adds later in tests/CMakeLists.txt, which sets safetyhook-ng.tests_TESTS, so it is appended
# when the directory is done.
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/threads_timeout.cmake" [=[
foreach(test IN LISTS safetyhook-ng.tests_TESTS safetyhook-ng.tests-shared_TESTS)
    if(test MATCHES "threads")
        set_tests_properties("${test}" PROPERTIES TIMEOUT 120)
    endif()
endforeach()
]=])
cmake_language(DEFER CALL set_property DIRECTORY APPEND PROPERTY
    TEST_INCLUDE_FILES "${CMAKE_CURRENT_BINARY_DIR}/threads_timeout.cmake")
