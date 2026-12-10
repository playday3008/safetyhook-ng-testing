cmake_minimum_required(VERSION 3.28)

project(safetyhook-ng VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Built through add_subdirectory or FetchContent, the library and Capstone follow the parent's
# runtime library and output layout; mixing CRTs fails to link (LNK2038).
if(PROJECT_IS_TOP_LEVEL)
    set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
    if(NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
        set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    endif()
    set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
    set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

    # Preset builds live in build/<preset>. Point build/compile_commands.json, which .clangd reads,
    # at the most recently configured or built one, see cmake/compile-db-link.cmake. Only Ninja and
    # Makefile generators write a compile database. Container builds (tools/container-run.sh) skip
    # it: their database names /src paths that do not exist on the host.
    cmake_path(GET CMAKE_BINARY_DIR PARENT_PATH SHNG_BUILD_ROOT)
    if(CMAKE_GENERATOR MATCHES "Ninja|Makefiles" AND SHNG_BUILD_ROOT STREQUAL "${CMAKE_SOURCE_DIR}/build"
       AND NOT DEFINED ENV{SHNG_NO_COMPILE_DB_LINK})
        cmake_path(GET CMAKE_BINARY_DIR FILENAME SHNG_BUILD_PRESET_DIR)
        set(COMPILE_DB_TARGET "${SHNG_BUILD_PRESET_DIR}/compile_commands.json")
        set(COMPILE_DB_LINK "${SHNG_BUILD_ROOT}/compile_commands.json")
        include(cmake/compile-db-link.cmake)
        add_custom_target(safetyhook-ng.compile_db_link ALL
            COMMAND "${CMAKE_COMMAND}"
                "-DCOMPILE_DB_TARGET=${COMPILE_DB_TARGET}" "-DCOMPILE_DB_LINK=${COMPILE_DB_LINK}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/compile-db-link.cmake"
            VERBATIM
        )
    endif()
endif()

option(SHNG_BUILD_TESTS "Build unit tests" OFF)
option(SHNG_WERROR "Treat warnings as errors" OFF)
option(SHNG_SHARED "Build a shared library" OFF)
option(SHNG_BUILD_MODULE "Build the C++ module interface" OFF)
option(SHNG_SYSTEM_CAPSTONE "Use a system-provided Capstone" OFF)
# The examples run as tests, so by default every build that runs the unit tests runs them too.
option(SHNG_BUILD_EXAMPLES "Build the usage examples" ${SHNG_BUILD_TESTS})
# The linux-*-musl-* presets for ARM64, ARM32 and RV64 build natively in their containers, and
# the freebsd-* ones in their VMs; anywhere else they would build host code under the wrong name.
set(SHNG_REQUIRE_PROCESSOR "" CACHE STRING "Regex CMAKE_SYSTEM_PROCESSOR must match, or empty")
if(SHNG_REQUIRE_PROCESSOR AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "${SHNG_REQUIRE_PROCESSOR}")
    message(FATAL_ERROR "CMAKE_SYSTEM_PROCESSOR is ${CMAKE_SYSTEM_PROCESSOR}, but this "
        "configuration needs one matching ${SHNG_REQUIRE_PROCESSOR}; run the preset through "
        "its container or VM runner in tools/")
endif()
# The freebsd-* presets build natively on a FreeBSD host, such as the VM tools/freebsd-vm.sh runs.
set(SHNG_REQUIRE_SYSTEM "" CACHE STRING "Regex CMAKE_SYSTEM_NAME must match, or empty")
if(SHNG_REQUIRE_SYSTEM AND NOT CMAKE_SYSTEM_NAME MATCHES "${SHNG_REQUIRE_SYSTEM}")
    message(FATAL_ERROR "CMAKE_SYSTEM_NAME is ${CMAKE_SYSTEM_NAME}, but this configuration "
        "needs one matching ${SHNG_REQUIRE_SYSTEM}; run the freebsd-* presets through "
        "tools/freebsd-vm.sh")
endif()

include(cmake/deps/capstone.cmake)

# clang-cl reads "-Wall" as "-Weverything", and only the frontend variant tells the two clang drivers apart.
set(SHNG_MSVC_FRONTEND $<OR:$<CXX_COMPILER_ID:MSVC>,$<STREQUAL:${CMAKE_CXX_COMPILER_FRONTEND_VARIANT},MSVC>>)

set(SHNG_WARNING_OPTIONS
    $<$<COMPILE_LANGUAGE:CXX>:
        $<${SHNG_MSVC_FRONTEND}:
            /W4
            $<$<BOOL:${SHNG_WERROR}>:/WX>
        >
        $<$<AND:$<CXX_COMPILER_ID:Clang,AppleClang,GNU>,$<NOT:${SHNG_MSVC_FRONTEND}>>:
            -Wall -Wextra -Wpedantic
            $<$<BOOL:${SHNG_WERROR}>:-Werror>
        >
    >
)

set(SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/decode/capstone.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/alloc.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/block_heap.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/breakpoint_engine.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/breakpoint_registry.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/call_site_engine.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/error.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/freeze_lock.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/heap.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/inline_engine.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/mid_engine.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/slot_engine.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/vmt_engine.cpp"
)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/x86/breakpoint.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/x86/jumps.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/x86/relocate.cpp"
    )
endif()
# The AArch64 encoders, relocator, trampoline and breakpoint slot layouts are pure computation,
# so test builds compile them on every host and their tests run there too.
if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|AARCH64|arm64|ARM64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/arm64/breakpoint.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/arm64/inline_plan.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/arm64/jumps.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/arm64/relocate.cpp"
    )
endif()
# The ARM32 encoders, relocator, trampoline and breakpoint slot layouts likewise.
if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm|armv[0-9]+[a-z]*)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/arm32/breakpoint.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/arm32/inline_plan.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/arm32/jumps.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/arm32/relocate.cpp"
    )
endif()
# The RV64 encoders, relocator, trampoline and breakpoint slot layouts likewise.
if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(riscv64|RISCV64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/rv64/breakpoint.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/rv64/inline_plan.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/rv64/jumps.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/rv64/relocate.cpp"
    )
endif()
if(WIN32)
    include(cmake/sources-windows.cmake)
elseif(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    include(cmake/sources-freebsd.cmake)
    # pthread and signal-mask calls resolve to stubs in libc unless libthr is linked.
    find_package(Threads REQUIRED)
else()
    include(cmake/sources-linux.cmake)
endif()

# Applies the library's compile, link and visibility settings to `target`. `shared` adds the
# SHNG_SHARED definition, which turns SHNG_API into the export/import attribute.
function(shng_configure_library target shared)
    target_compile_features(${target} PUBLIC cxx_std_23)

    target_include_directories(${target}
        PUBLIC  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )

    target_compile_options(${target} PRIVATE
        ${SHNG_WARNING_OPTIONS}
        $<$<COMPILE_LANGUAGE:CXX>:
            $<${SHNG_MSVC_FRONTEND}:/EHs-c- /GR->
            $<$<NOT:${SHNG_MSVC_FRONTEND}>:-fno-exceptions -fno-rtti>
        >
    )

    target_compile_definitions(${target}
        PRIVATE
            SHNG_BUILDING
            $<$<BOOL:${WIN32}>:_HAS_EXCEPTIONS=0 WIN32_LEAN_AND_MEAN NOMINMAX>
    )
    if(shared)
        target_compile_definitions(${target} PUBLIC SHNG_SHARED)
    endif()

    set_target_properties(${target} PROPERTIES
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
        POSITION_INDEPENDENT_CODE ON
    )

    target_link_libraries(${target} PRIVATE shng::capstone)
    if(SHNG_CAPSTONE_AARCH64)
        target_compile_definitions(${target} PRIVATE SHNG_CAPSTONE_AARCH64)
    endif()
    if(SHNG_CAPSTONE_RISCV)
        target_compile_definitions(${target} PRIVATE SHNG_CAPSTONE_RISCV)
    endif()
    if(SHNG_CAPSTONE_ARM32)
        target_compile_definitions(${target} PRIVATE SHNG_CAPSTONE_ARM32)
    endif()
    if(WIN32)
        target_link_libraries(${target} PRIVATE ntdll)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
        target_link_libraries(${target} PRIVATE Threads::Threads)
    endif()
endfunction()

if(SHNG_SHARED)
    add_library(safetyhook-ng SHARED ${SHNG_SOURCES})
else()
    add_library(safetyhook-ng STATIC ${SHNG_SOURCES})
endif()
add_library(safetyhook-ng::safetyhook-ng ALIAS safetyhook-ng)
shng_configure_library(safetyhook-ng ${SHNG_SHARED})
if(SHNG_SHARED AND NOT WIN32 AND NOT APPLE)
    set(SHNG_EXPORT_MAP "${CMAKE_CURRENT_SOURCE_DIR}/cmake/exports.map")
    target_link_options(safetyhook-ng PRIVATE "LINKER:--version-script=${SHNG_EXPORT_MAP}")
    set_property(TARGET safetyhook-ng APPEND PROPERTY LINK_DEPENDS "${SHNG_EXPORT_MAP}")
endif()

# The unit tests reach into src/ and call internal symbols that the shared library does not
# export, so a shared build also builds a static copy for them.
if(SHNG_SHARED AND SHNG_BUILD_TESTS)
    add_library(safetyhook-ng.static STATIC EXCLUDE_FROM_ALL ${SHNG_SOURCES})
    shng_configure_library(safetyhook-ng.static OFF)
endif()

if(SHNG_BUILD_MODULE)
    add_library(safetyhook-ng.module STATIC)
    add_library(safetyhook-ng::module ALIAS safetyhook-ng.module)
    target_sources(safetyhook-ng.module
        PUBLIC
            FILE_SET CXX_MODULES
            BASE_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/module"
            FILES "${CMAKE_CURRENT_SOURCE_DIR}/module/shng.cppm"
    )
    target_link_libraries(safetyhook-ng.module PUBLIC safetyhook-ng)
    # CMake passes both --precompile and -c when it builds a consumer's BMI, and clang reports
    # the -c as unused, which SHNG_WERROR would turn into an error.
    target_compile_options(safetyhook-ng.module PRIVATE
        ${SHNG_WARNING_OPTIONS}
        $<$<AND:$<CXX_COMPILER_ID:Clang>,$<NOT:${SHNG_MSVC_FRONTEND}>>:-Wno-unused-command-line-argument>
    )
    # GCC before 15.3 ICEs in nonnull_arg_p on a unit that imports the module with
    # _FORTIFY_SOURCE on, which Ubuntu's GCC turns on by default.
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 15.3)
        target_compile_options(safetyhook-ng.module PUBLIC -U_FORTIFY_SOURCE)
    endif()
    set_target_properties(safetyhook-ng.module PROPERTIES CXX_SCAN_FOR_MODULES ON)
endif()

if(SHNG_BUILD_TESTS)
    enable_testing()
    include(cmake/deps/catch2.cmake)
    add_subdirectory(tests)
endif()

if(SHNG_BUILD_EXAMPLES)
    enable_testing()
    add_subdirectory(examples)
endif()
