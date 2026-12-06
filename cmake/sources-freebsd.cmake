include("${CMAKE_CURRENT_LIST_DIR}/sources-posix.cmake")

list(APPEND SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/os.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/vmmap.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/freebsd/memory.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/freebsd/signal_stop.cpp"
)

# The breakpoint trap handler, where the saved context has a conversion to shng::context.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/breakpoint_context_x86.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/breakpoint_signal.cpp"
    )
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|AARCH64|arm64|ARM64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/breakpoint_context_arm64.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/breakpoint_signal.cpp"
    )
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(riscv64|RISCV64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/breakpoint_context_rv64.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/breakpoint_signal.cpp"
    )
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm|armv[0-9]+[a-z]*)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/breakpoint_context_arm32.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/breakpoint_signal.cpp"
    )
endif()
