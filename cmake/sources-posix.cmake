# Sources shared by the POSIX systems; each OS's list includes this one.
list(APPEND SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/elf.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/os.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/peek.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/regions.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/posix/mem_fd.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/posix/memory.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/posix/signal_freeze.cpp"
)

# got_hook calls dlsym, which lives in libdl before glibc 2.34. The library targets are created
# after this file is included, so the link is added once the directory is processed.
function(shng_link_dl)
    foreach(target IN ITEMS safetyhook-ng safetyhook-ng.static)
        if(TARGET ${target})
            target_link_libraries(${target} PRIVATE ${CMAKE_DL_LIBS})
        endif()
    endforeach()
endfunction()
cmake_language(DEFER CALL shng_link_dl)
