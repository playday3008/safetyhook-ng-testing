list(APPEND SHNG_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/linux/elf.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/linux/os.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/os/posix/maps.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/linux/memory.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/policy/linux/signal_stop.cpp"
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
