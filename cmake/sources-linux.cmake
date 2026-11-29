include("${CMAKE_CURRENT_LIST_DIR}/sources-posix.cmake")

list(APPEND SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/linux/maps.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/linux/os.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/linux/memory.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/linux/signal_stop.cpp"
)
