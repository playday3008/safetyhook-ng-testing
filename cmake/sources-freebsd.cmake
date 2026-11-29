include("${CMAKE_CURRENT_LIST_DIR}/sources-posix.cmake")

# got_hook is not declared on FreeBSD until its relocation names are shimmed and its tests run
# there.
list(REMOVE_ITEM SHNG_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/elf.cpp")

list(APPEND SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/os.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/freebsd/vmmap.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/freebsd/memory.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/freebsd/signal_stop.cpp"
)
