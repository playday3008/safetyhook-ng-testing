list(APPEND SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/os.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/pe.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/thread.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/windows/memory.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/windows/suspend_all.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/windows/trap.cpp"
)

# The breakpoint trap handler, where the saved context has a conversion to shng::context.
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86|X86|i[3-6]86|x86_64|X86_64|AMD64|amd64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/breakpoint_context_x86.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/breakpoint_dr.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/breakpoint_veh.cpp"
    )
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|AARCH64|arm64|ARM64)$")
    list(APPEND SHNG_SOURCES
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/breakpoint_context_arm64.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/breakpoint_veh.cpp"
    )
endif()
