include_guard(GLOBAL)

# Set when the Capstone in use carries the AArch64 module. A system Capstone is assumed not to,
# unless the caller passes -DSHNG_CAPSTONE_AARCH64=ON for a 6.x install.
option(SHNG_CAPSTONE_AARCH64 "Capstone provides the AArch64 module" OFF)

if(SHNG_SYSTEM_CAPSTONE)
    find_package(capstone CONFIG REQUIRED)
    if(NOT TARGET shng::capstone)
        add_library(shng::capstone INTERFACE IMPORTED)
        if(TARGET capstone::capstone)
            target_link_libraries(shng::capstone INTERFACE capstone::capstone)
        else()
            target_link_libraries(shng::capstone INTERFACE capstone)
        endif()
    endif()
    return()
endif()

include(FetchContent)

FetchContent_Declare(capstone
    GIT_REPOSITORY https://github.com/capstone-engine/capstone.git
    GIT_TAG        6fb96b12925a33ddc36805702a524a890d2ba09b # 6.0.0-Alpha11
    GIT_PROGRESS   TRUE
    EXCLUDE_FROM_ALL
)

set(CAPSTONE_ARCHITECTURE_DEFAULT OFF CACHE BOOL "" FORCE)
# The library decodes only its own architecture. Test builds compile both modules on every host,
# so the decoder tests of each architecture also run on the other.
set(_shng_cs_x86 OFF)
set(_shng_cs_aarch64 OFF)
if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    set(_shng_cs_x86 ON)
endif()
if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|AARCH64|arm64|ARM64)$")
    set(_shng_cs_aarch64 ON)
endif()
if(_shng_cs_aarch64)
    set(SHNG_CAPSTONE_AARCH64 ON)
endif()
set(CAPSTONE_X86_SUPPORT     ${_shng_cs_x86}     CACHE BOOL "" FORCE)
set(CAPSTONE_AARCH64_SUPPORT ${_shng_cs_aarch64} CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_STATIC_LIBS     ON  CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_SHARED_LIBS     OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_DIET            OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_CSTOOL          OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_LEGACY_TESTS    OFF CACHE BOOL "" FORCE)
set(CAPSTONE_BUILD_CSTEST          OFF CACHE BOOL "" FORCE)
set(CAPSTONE_INSTALL               OFF CACHE BOOL "" FORCE)
set(CAPSTONE_USE_DEFAULT_ALLOC     ON  CACHE BOOL "" FORCE)
# Capstone then inherits CMAKE_MSVC_RUNTIME_LIBRARY instead of forcing the static CRT.
set(CAPSTONE_BUILD_STATIC_MSVC_RUNTIME OFF CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(capstone)

set_target_properties(capstone_static PROPERTIES
    POSITION_INDEPENDENT_CODE ON
    C_VISIBILITY_PRESET hidden
)

# Promote Capstone includes to SYSTEM to suppress warnings from its headers.
get_target_property(_cs_inc capstone_static INTERFACE_INCLUDE_DIRECTORIES)
set_target_properties(capstone_static PROPERTIES INTERFACE_INCLUDE_DIRECTORIES "")
target_include_directories(capstone_static SYSTEM INTERFACE ${_cs_inc})

add_library(shng::capstone ALIAS capstone_static)
