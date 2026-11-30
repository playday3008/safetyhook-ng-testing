include_guard(GLOBAL)

# SHNG_CAPSTONE_AARCH64 is set when the Capstone in use carries the AArch64 module.
set(SHNG_CAPSTONE_AARCH64 OFF)
# SHNG_CAPSTONE_RISCV is set when the Capstone in use carries the RISC-V module.
set(SHNG_CAPSTONE_RISCV OFF)
# SHNG_CAPSTONE_ARM32 is set when the Capstone in use carries the ARM module (Capstone 6).
set(SHNG_CAPSTONE_ARM32 OFF)
set(_shng_arm32_target FALSE)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm|ARM|armv[0-9]+[a-z]*|armhf)$")
    set(_shng_arm32_target TRUE)
endif()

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

    include(CheckCXXSourceCompiles)
    set(CMAKE_REQUIRED_LIBRARIES shng::capstone)
    check_cxx_source_compiles("
        #include <capstone/capstone.h>
        int main() { return static_cast<int>(CS_ARCH_AARCH64); }"
        SHNG_SYSTEM_CAPSTONE_HAS_AARCH64)
    unset(CMAKE_REQUIRED_LIBRARIES)
    # As in the fetched build, RISC-V decoding is wanted only for an RV64 target or the tests,
    # which skip the RISC-V cases without it. Capstone 5 has CS_ARCH_RISCV too, but not the
    # Capstone 6 extension modes the decoder sets, so the probe names one of those.
    if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(riscv64|RISCV64)$")
        set(CMAKE_REQUIRED_LIBRARIES shng::capstone)
        check_cxx_source_compiles("
            #include <capstone/capstone.h>
            int main() {
                return static_cast<int>(CS_ARCH_RISCV) + static_cast<int>(CS_MODE_RISCV_FD);
            }"
            SHNG_SYSTEM_CAPSTONE_HAS_RISCV6)
        unset(CMAKE_REQUIRED_LIBRARIES)
        if(SHNG_SYSTEM_CAPSTONE_HAS_RISCV6)
            set(SHNG_CAPSTONE_RISCV ON)
        elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(riscv64|RISCV64)$")
            message(FATAL_ERROR
                "The system Capstone has no Capstone 6 RISC-V module (CS_MODE_RISCV_FD); "
                "Capstone 6 is required for RISC-V.")
        endif()
    endif()
    # Capstone 5 has CS_ARCH_ARM too, but its condition codes are ARM_CC_*; ARMCC_AL exists only in
    # Capstone 6, whose ARM detail the decoder reads.
    if(SHNG_BUILD_TESTS OR _shng_arm32_target)
        set(CMAKE_REQUIRED_LIBRARIES shng::capstone)
        check_cxx_source_compiles("
            #include <capstone/capstone.h>
            int main() {
                return static_cast<int>(CS_ARCH_ARM) + static_cast<int>(ARMCC_AL);
            }"
            SHNG_SYSTEM_CAPSTONE_HAS_ARM6)
        unset(CMAKE_REQUIRED_LIBRARIES)
        if(SHNG_SYSTEM_CAPSTONE_HAS_ARM6)
            set(SHNG_CAPSTONE_ARM32 ON)
        elseif(_shng_arm32_target)
            message(FATAL_ERROR
                "The system Capstone has no Capstone 6 ARM module (ARMCC_AL); "
                "Capstone 6 is required for ARM32.")
        endif()
    endif()
    if(SHNG_SYSTEM_CAPSTONE_HAS_AARCH64)
        set(SHNG_CAPSTONE_AARCH64 ON)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|AARCH64|arm64|ARM64)$")
        message(FATAL_ERROR
            "The system Capstone has no AArch64 module (CS_ARCH_AARCH64); Capstone 6 is required "
            "for an ARM64 target.")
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
# The library decodes only its own architecture. Test builds compile all four modules on every
# host, so the decoder tests of each architecture also run on the others.
set(_shng_cs_x86 OFF)
set(_shng_cs_aarch64 OFF)
set(_shng_cs_riscv OFF)
set(_shng_cs_arm OFF)
if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    set(_shng_cs_x86 ON)
endif()
if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|AARCH64|arm64|ARM64)$")
    set(_shng_cs_aarch64 ON)
endif()
if(SHNG_BUILD_TESTS OR CMAKE_SYSTEM_PROCESSOR MATCHES "^(riscv64|RISCV64)$")
    set(_shng_cs_riscv ON)
endif()
if(SHNG_BUILD_TESTS OR _shng_arm32_target)
    set(_shng_cs_arm ON)
endif()
if(_shng_cs_arm)
    set(SHNG_CAPSTONE_ARM32 ON)
endif()
if(_shng_cs_aarch64)
    set(SHNG_CAPSTONE_AARCH64 ON)
endif()
if(_shng_cs_riscv)
    set(SHNG_CAPSTONE_RISCV ON)
endif()
set(CAPSTONE_X86_SUPPORT     ${_shng_cs_x86}     CACHE BOOL "" FORCE)
set(CAPSTONE_AARCH64_SUPPORT ${_shng_cs_aarch64} CACHE BOOL "" FORCE)
set(CAPSTONE_RISCV_SUPPORT   ${_shng_cs_riscv}   CACHE BOOL "" FORCE)
set(CAPSTONE_ARM_SUPPORT     ${_shng_cs_arm}     CACHE BOOL "" FORCE)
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
