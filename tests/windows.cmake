target_sources(safetyhook-ng.tests PRIVATE
    test_alloc_windows_h.cpp
    test_os.cpp
    test_memory_policy_windows.cpp
    test_threads_windows.cpp
    support/code_buffer.cpp
)
