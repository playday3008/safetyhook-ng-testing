list(APPEND SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/os.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/windows/pe.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/windows/memory.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/windows/suspend_all.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/windows/trap.cpp"
)
