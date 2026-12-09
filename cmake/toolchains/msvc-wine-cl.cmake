# Common toolchain logic for cross-compiling Windows binaries from Linux with MSVC's own cl and
# link, run under wine through the msvc-wine wrappers, which set up the MSVC and Windows SDK
# include and library paths themselves.
#
# Do not use directly: include from an arch-specific toolchain file that sets
# CMAKE_SYSTEM_PROCESSOR and TOOLCHAIN_ARCH first.

set(CMAKE_SYSTEM_NAME Windows)

if(NOT DEFINED MSVC_WINE_ROOT)
    set(MSVC_WINE_ROOT "$ENV{HOME}/.msvc")
endif()
set(_msvc_wine_bin "${MSVC_WINE_ROOT}/bin/${TOOLCHAIN_ARCH}")
if(NOT EXISTS "${_msvc_wine_bin}/cl")
    message(FATAL_ERROR
        "No msvc-wine wrappers found under ${_msvc_wine_bin}. "
        "Run msvc-wine install first: vsdownload.py --accept-license --dest ~/.msvc && install.sh ~/.msvc")
endif()

set(CMAKE_C_COMPILER   "${_msvc_wine_bin}/cl")
set(CMAKE_CXX_COMPILER "${_msvc_wine_bin}/cl")
set(CMAKE_LINKER       "${_msvc_wine_bin}/link")
set(CMAKE_AR           "${_msvc_wine_bin}/lib")
set(CMAKE_RC_COMPILER  "${_msvc_wine_bin}/rc")
set(CMAKE_MT           "${_msvc_wine_bin}/mt")

# Lets ctest run the Windows test executables on the build host. An arch-specific file sets
# MSVC_WINE_BUILD_ONLY when wine cannot run its binaries.
if(NOT MSVC_WINE_BUILD_ONLY)
    find_program(WINE_EXECUTABLE wine)
    if(WINE_EXECUTABLE)
        # Without winedbg a crash ends the test process, where its crash dialog would wait for a
        # click and stall the run.
        set(CMAKE_CROSSCOMPILING_EMULATOR env WINEDLLOVERRIDES=winedbg.exe=d "${WINE_EXECUTABLE}")
    else()
        message(WARNING "wine not found: the cross-compiled tests will build but cannot be run")
    endif()
endif()

set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
