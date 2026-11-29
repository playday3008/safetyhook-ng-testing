target_sources(safetyhook-ng.tests PRIVATE
    "${CMAKE_CURRENT_LIST_DIR}/support/code_buffer.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_memory_policy_freebsd.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_os.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_vmmap_freebsd.cpp"
)
