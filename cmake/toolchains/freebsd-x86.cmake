# 32-bit i386 on an amd64 FreeBSD host, against the base system's lib32. CMake keeps
# CMAKE_SYSTEM_PROCESSOR only when CMAKE_SYSTEM_NAME is set as well; the binaries run on the
# build host, so this is not a cross build.
set(CMAKE_SYSTEM_NAME FreeBSD)
set(CMAKE_SYSTEM_PROCESSOR i386)
set(CMAKE_CROSSCOMPILING FALSE)
set(CMAKE_C_FLAGS_INIT             "-m32")
set(CMAKE_CXX_FLAGS_INIT           "-m32")
set(CMAKE_EXE_LINKER_FLAGS_INIT    "-m32")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-m32")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "-m32")
