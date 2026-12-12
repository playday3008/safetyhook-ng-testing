# Each example is a small program that checks its own result. It is also a test, so every preset
# that runs the unit tests runs the examples on its OS and architecture. A run succeeds when the
# program exits with status 0 and its last line on stdout is exactly "ok"; the FreeBSD armv7
# runner checks the line, since an arm64 kernel can end a 32-bit process with status 0 early. The
# number in the file name is the suggested reading order; the target and test names drop it
# (01_inline_hook.cpp builds safetyhook-ng.example.inline_hook, test example.inline_hook).
function(shng_add_example file)
    cmake_parse_arguments(PARSE_ARGV 1 ARG "MODULE" "" "")
    string(REGEX REPLACE "^[0-9]+_" "" name "${file}")
    set(target safetyhook-ng.example.${name})
    add_executable(${target} ${file}.cpp)
    if(ARG_MODULE)
        target_link_libraries(${target} PRIVATE safetyhook-ng::module)
        set_target_properties(${target} PROPERTIES CXX_SCAN_FOR_MODULES ON)
    else()
        target_link_libraries(${target} PRIVATE safetyhook-ng)
    endif()
    target_compile_options(${target} PRIVATE ${SHNG_WARNING_OPTIONS})
    set_target_properties(${target} PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/examples"
    )
    # Windows finds a DLL next to the executable, not in the library's output directory.
    if(WIN32 AND SHNG_SHARED)
        add_custom_command(TARGET ${target} POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                    "$<TARGET_RUNTIME_DLLS:${target}>" "$<TARGET_FILE_DIR:${target}>"
            COMMAND_EXPAND_LISTS
        )
    endif()
    add_test(NAME example.${name} COMMAND ${target})
    # The unit tests' per-case limit: far above the slowest emulated run.
    set_tests_properties(example.${name} PROPERTIES TIMEOUT 600)
endfunction()

shng_add_example(01_inline_hook)
shng_add_example(02_error_handling)
shng_add_example(03_mid_hook)
shng_add_example(04_vmt_hook)
shng_add_example(05_pointer_hook)
shng_add_example(06_call_site_hook)
if(CMAKE_SYSTEM_NAME MATCHES "^(Linux|FreeBSD)$")
    shng_add_example(07_got_hook)
endif()
if(WIN32)
    shng_add_example(08_iat_hook)
    shng_add_example(09_eat_hook)
endif()
# Where breakpoint hooks have a trap handler: Linux, FreeBSD and Windows on x86 and x64, Linux and
# FreeBSD on ARM64, RV64 and ARM32.
if((CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$" AND
    (CMAKE_SYSTEM_NAME MATCHES "^(Linux|FreeBSD)$" OR WIN32)) OR
   (CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|AARCH64|arm64|ARM64|riscv64|RISCV64|arm|armv[0-9]+[a-z]*)$" AND
    CMAKE_SYSTEM_NAME MATCHES "^(Linux|FreeBSD)$"))
    shng_add_example(10_breakpoint_hook)
endif()
shng_add_example(11_batch)
shng_add_example(12_policies)
shng_add_example(13_observer)
shng_add_example(14_threads)
find_package(Threads REQUIRED)
target_link_libraries(safetyhook-ng.example.threads PRIVATE Threads::Threads)
shng_add_example(15_alloc)
shng_add_example(16_heap)
if(SHNG_BUILD_MODULE)
    shng_add_example(17_module MODULE)
endif()
