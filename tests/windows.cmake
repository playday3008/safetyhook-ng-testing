target_sources(safetyhook-ng.tests PRIVATE
    test_alloc_windows_h.cpp
    test_os.cpp
    test_memory_policy_windows.cpp
    test_threads_windows.cpp
    support/code_buffer.cpp
)

# Loaded and unloaded by test_threads_windows.cpp; next to the test executable so LoadLibrary
# finds it in the application directory.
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
