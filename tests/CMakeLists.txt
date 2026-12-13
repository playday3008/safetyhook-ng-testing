# Unit tests reach into src/ for internal symbols; a shared build links them against the static
# copy, which exports nothing and hides nothing.
if(TARGET safetyhook-ng.static)
    set(SHNG_INTERNAL_LIBRARY safetyhook-ng.static)
else()
    set(SHNG_INTERNAL_LIBRARY safetyhook-ng)
endif()

add_executable(safetyhook-ng.tests
    test_alloc.cpp
    test_arm32_inline_plan.cpp
    test_arm32_relocate.cpp
    test_arm32_stubs.cpp
    test_arm64_inline.cpp
    test_arm64_relocate.cpp
    test_arm64_stubs.cpp
    test_batch.cpp
    test_breakpoint_plan.cpp
    test_call_site_hook.cpp
    test_config.cpp
    test_decode.cpp
    test_easy.cpp
    test_error.cpp
    test_heap.cpp
    test_inline_hook.cpp
    test_mid_hook.cpp
    test_pointer_hook.cpp
    test_policy_concepts.cpp
    test_time_scale.cpp
    test_rv64_inline_plan.cpp
    test_rv64_relocate.cpp
    test_rv64_stubs.cpp
    test_umbrella.cpp
    test_vmt_hook.cpp
    test_vmt_rtti.cpp
)

# Tests already build with RTTI (only the library uses -fno-rtti or /GR-). The flag is set
# explicitly here because test_vmt_rtti.cpp relies on typeid and dynamic_cast.
set_source_files_properties(test_vmt_rtti.cpp PROPERTIES
    COMPILE_OPTIONS "$<IF:${SHNG_MSVC_FRONTEND},/GR,-frtti>"
)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    target_sources(safetyhook-ng.tests PRIVATE
        test_x86_relocate.cpp
        test_x86_stubs.cpp
    )
endif()
# Where software breakpoint hooks have a trap handler to test: Linux, FreeBSD and Windows on x86
# and x64, Linux and FreeBSD on ARM64, RV64 and ARM32 (Windows ARM64 is built, not run).
if((CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$" AND
    (CMAKE_SYSTEM_NAME MATCHES "^(Linux|FreeBSD)$" OR WIN32)) OR
   (CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|AARCH64|arm64|ARM64|riscv64|RISCV64|arm|armv[0-9]+[a-z]*)$" AND
    CMAKE_SYSTEM_NAME MATCHES "^(Linux|FreeBSD)$"))
    target_sources(safetyhook-ng.tests PRIVATE
        test_breakpoint_hook.cpp
        test_breakpoint_registry.cpp
    )
    # Every breakpoint hook test in one process, sharing one trap handler and registry, so
    # `ctest -R breakpoint` selects all of them.
    add_test(NAME breakpoint.hooks COMMAND safetyhook-ng.tests "[breakpoint]")
    # set_heap is once-only per process.
    add_test(NAME isolated.breakpoint_hook_box COMMAND safetyhook-ng.tests "[isolated_bp]")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm|armv[0-9]+[a-z]*)$")
        # The same with every hooked code buffer in Thumb state; without the variable they are
        # A32.
        add_test(NAME breakpoint.hooks.thumb COMMAND safetyhook-ng.tests "[breakpoint]")
        set_tests_properties(breakpoint.hooks.thumb PROPERTIES
            ENVIRONMENT "SHNG_TEST_BREAKPOINT_THUMB=1"
        )
    endif()
endif()

if(WIN32)
    include("${CMAKE_CURRENT_LIST_DIR}/windows.cmake")
elseif(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    include("${CMAKE_CURRENT_LIST_DIR}/freebsd.cmake")
else()
    include("${CMAKE_CURRENT_LIST_DIR}/linux.cmake")
endif()

target_link_libraries(safetyhook-ng.tests PRIVATE
    ${SHNG_INTERNAL_LIBRARY}
    Catch2::Catch2WithMain
)

target_include_directories(safetyhook-ng.tests PRIVATE
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_options(safetyhook-ng.tests PRIVATE ${SHNG_WARNING_OPTIONS})
# Cases that reach into src/ for internal symbols build only here, not in the shared-library tests.
target_compile_definitions(safetyhook-ng.tests PRIVATE SHNG_TEST_INTERNALS)
if(SHNG_CAPSTONE_AARCH64)
    target_compile_definitions(safetyhook-ng.tests PRIVATE SHNG_CAPSTONE_AARCH64)
endif()
if(SHNG_CAPSTONE_RISCV)
    target_compile_definitions(safetyhook-ng.tests PRIVATE SHNG_CAPSTONE_RISCV)
endif()
if(SHNG_CAPSTONE_ARM32)
    target_compile_definitions(safetyhook-ng.tests PRIVATE SHNG_CAPSTONE_ARM32)
endif()

set_target_properties(safetyhook-ng.tests PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
)

# PRE_TEST defers enumeration to test time, so a cross-compiled test binary is
# not executed during the build.
list(APPEND CMAKE_MODULE_PATH "${catch2_SOURCE_DIR}/extras")
include(Catch)
# A hung test fails after its TIMEOUT instead of stalling the run. The limits are an order of
# magnitude above the slowest emulated runs (TCG VMs), so slow emulation alone never
# trips them; the multi-case aggregates below get the larger one.
set(SHNG_TEST_TIMEOUT 600)
set(SHNG_AGGREGATE_TEST_TIMEOUT 1200)
catch_discover_tests(safetyhook-ng.tests DISCOVERY_MODE PRE_TEST
    PROPERTIES TIMEOUT ${SHNG_TEST_TIMEOUT}
)

# set_heap is once-only per process, so each of these runs in a fresh process.
add_test(NAME isolated.set_heap COMMAND safetyhook-ng.tests "[isolated]")
add_test(NAME isolated.set_heap_after_use COMMAND safetyhook-ng.tests "[isolated_mark]")
add_test(NAME isolated.alloc_free_no_heap COMMAND safetyhook-ng.tests "[isolated_alloc]")
add_test(NAME isolated.decoder_heap COMMAND safetyhook-ng.tests "[isolated_decode]")
add_test(NAME isolated.vtable_block COMMAND safetyhook-ng.tests "[isolated_vmt]")
add_test(NAME isolated.mid_hook_box COMMAND safetyhook-ng.tests "[isolated_mid]")

# Header-only consumers must build without exceptions and RTTI, the way the library does.
add_executable(safetyhook-ng.noexcept-consumer consumer/noexcept_consumer.cpp)
target_link_libraries(safetyhook-ng.noexcept-consumer PRIVATE safetyhook-ng)
target_compile_options(safetyhook-ng.noexcept-consumer PRIVATE
    ${SHNG_WARNING_OPTIONS}
    $<$<COMPILE_LANGUAGE:CXX>:
        $<${SHNG_MSVC_FRONTEND}:/EHs-c- /GR->
        $<$<NOT:${SHNG_MSVC_FRONTEND}>:-fno-exceptions -fno-rtti>
    >
)
target_compile_definitions(safetyhook-ng.noexcept-consumer PRIVATE
    $<$<BOOL:${WIN32}>:_HAS_EXCEPTIONS=0 WIN32_LEAN_AND_MEAN NOMINMAX>
)
set_target_properties(safetyhook-ng.noexcept-consumer PROPERTIES
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
)
add_test(NAME noexcept_consumer COMMAND safetyhook-ng.noexcept-consumer)

if(SHNG_SHARED)
    include("${CMAKE_CURRENT_LIST_DIR}/shared.cmake")
endif()

if(SHNG_BUILD_MODULE)
    add_executable(safetyhook-ng.module-consumer consumer/module_consumer.cpp)
    target_link_libraries(safetyhook-ng.module-consumer PRIVATE safetyhook-ng::module)
    target_compile_options(safetyhook-ng.module-consumer PRIVATE ${SHNG_WARNING_OPTIONS})
    set_target_properties(safetyhook-ng.module-consumer PROPERTIES
        CXX_STANDARD 23
        CXX_STANDARD_REQUIRED ON
        CXX_EXTENSIONS OFF
        CXX_SCAN_FOR_MODULES ON
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
    )
    add_test(NAME module_consumer COMMAND safetyhook-ng.module-consumer)
endif()

# Every add_test above and in the per-OS files: the aggregates that run a whole tag in one
# process get the long limit, the rest of them the per-case one.
foreach(shng_test IN ITEMS
    breakpoint.hooks breakpoint.hooks.thumb threads.linux threads.freebsd
    got.full_relro
    isolated.set_heap isolated.set_heap_after_use isolated.alloc_free_no_heap
    isolated.decoder_heap isolated.vtable_block isolated.mid_hook_box isolated.breakpoint_hook_box
    shared.isolated.alloc_free_no_heap shared.isolated.vtable_block shared.isolated.mid_hook_box
    noexcept_consumer module_consumer shared_consumer)
    if(TEST ${shng_test})
        if(shng_test MATCHES "^(breakpoint|threads)")
            set_tests_properties(${shng_test} PROPERTIES TIMEOUT ${SHNG_AGGREGATE_TEST_TIMEOUT})
        else()
            set_tests_properties(${shng_test} PROPERTIES TIMEOUT ${SHNG_TEST_TIMEOUT})
        endif()
    endif()
endforeach()
