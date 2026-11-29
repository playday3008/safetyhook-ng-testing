target_sources(safetyhook-ng.tests PRIVATE
    "${CMAKE_CURRENT_LIST_DIR}/support/code_buffer.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_memory_policy_freebsd.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_os.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_vmmap_freebsd.cpp"
)

target_sources(safetyhook-ng.tests PRIVATE "${CMAKE_CURRENT_LIST_DIR}/test_threads_freebsd.cpp")
# Every thread policy test in one process, so `ctest -R threads` selects all of them.
add_test(NAME threads.freebsd COMMAND safetyhook-ng.tests "[threads]")
