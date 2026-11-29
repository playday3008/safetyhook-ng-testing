include("${CMAKE_CURRENT_LIST_DIR}/sources-posix.cmake")

list(APPEND SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/os.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/vmmap.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/freebsd/memory.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/freebsd/signal_stop.cpp"
)
