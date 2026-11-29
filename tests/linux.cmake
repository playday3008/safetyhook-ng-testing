target_sources(safetyhook-ng.tests PRIVATE
    "${CMAKE_CURRENT_LIST_DIR}/support/code_buffer.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_memory_policy_linux.cpp"
    "${CMAKE_CURRENT_LIST_DIR}/test_os.cpp"
)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    target_sources(safetyhook-ng.tests PRIVATE "${CMAKE_CURRENT_LIST_DIR}/test_threads_linux.cpp")
    # Every thread policy test in one process, so `ctest -R threads` selects all of them.
    add_test(NAME threads.linux COMMAND safetyhook-ng.tests "[threads]")
endif()
