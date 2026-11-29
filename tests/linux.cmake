include("${CMAKE_CURRENT_LIST_DIR}/posix.cmake")

target_sources(safetyhook-ng.tests PRIVATE
    "${CMAKE_CURRENT_LIST_DIR}/test_memory_policy_linux.cpp"
)

target_sources(safetyhook-ng.tests PRIVATE "${CMAKE_CURRENT_LIST_DIR}/test_threads_linux.cpp")
# Every thread policy test in one process, so `ctest -R threads` selects all of them.
add_test(NAME threads.linux COMMAND safetyhook-ng.tests "[threads]")
