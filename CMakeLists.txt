cmake_minimum_required(VERSION 3.28)

project(safetyhook-ng VERSION 0.1.0 LANGUAGES C CXX ASM)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")

option(SHNG_BUILD_TESTS "Build unit tests" OFF)
option(SHNG_WERROR "Treat warnings as errors" OFF)
option(SHNG_SHARED "Build a shared library" OFF)
option(SHNG_BUILD_MODULE "Build the C++ module interface" OFF)
option(SHNG_SYSTEM_CAPSTONE "Use a system-provided Capstone" OFF)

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
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/error.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/freeze_lock.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/heap.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/vmt_engine.cpp"
)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/x86/jumps.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/arch/x86/relocate.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/inline_engine.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/engine/mid_engine.cpp"
    )
endif()
if(WIN32)
    include(cmake/sources-windows.cmake)
else()
    include(cmake/sources-linux.cmake)
endif()

if(SHNG_SHARED)
    add_library(safetyhook-ng SHARED ${SHNG_SOURCES})
else()
    add_library(safetyhook-ng STATIC ${SHNG_SOURCES})
endif()
add_library(safetyhook-ng::safetyhook-ng ALIAS safetyhook-ng)

target_compile_features(safetyhook-ng PUBLIC cxx_std_23)

target_include_directories(safetyhook-ng
    PUBLIC  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_options(safetyhook-ng PRIVATE
    ${SHNG_WARNING_OPTIONS}
    $<$<COMPILE_LANGUAGE:CXX>:
        $<${SHNG_MSVC_FRONTEND}:/EHs-c- /GR->
        $<$<NOT:${SHNG_MSVC_FRONTEND}>:-fno-exceptions -fno-rtti>
    >
)

target_compile_definitions(safetyhook-ng
    PRIVATE
        SHNG_BUILDING
        $<$<BOOL:${WIN32}>:_HAS_EXCEPTIONS=0 WIN32_LEAN_AND_MEAN NOMINMAX>
    PUBLIC
        $<$<BOOL:${SHNG_SHARED}>:SHNG_SHARED>
)

set_target_properties(safetyhook-ng PROPERTIES
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    POSITION_INDEPENDENT_CODE ON
)

target_link_libraries(safetyhook-ng PRIVATE shng::capstone)
if(WIN32)
    target_link_libraries(safetyhook-ng PRIVATE ntdll)
endif()

if(SHNG_BUILD_TESTS)
    enable_testing()
    include(cmake/deps/catch2.cmake)
    add_subdirectory(tests)
endif()
