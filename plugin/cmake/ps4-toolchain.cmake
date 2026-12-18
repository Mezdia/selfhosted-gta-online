set(CMAKE_SYSTEM_NAME FreeBSD)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

if(NOT DEFINED ENV{OO_PS4_TOOLCHAIN})
    message(FATAL_ERROR "OO_PS4_TOOLCHAIN is not set")
endif()

set(OO_PS4_TOOLCHAIN "$ENV{OO_PS4_TOOLCHAIN}")

# Toolchain executables carry the .exe suffix on Windows hosts; pick the
# spelling that exists so the same file works for host and cross builds.
set(_lso_tool_exe "")
if(WIN32 AND EXISTS "${OO_PS4_TOOLCHAIN}/bin/clang.exe")
    set(_lso_tool_exe ".exe")
endif()

set(CMAKE_C_COMPILER "${OO_PS4_TOOLCHAIN}/bin/clang${_lso_tool_exe}")
set(CMAKE_CXX_COMPILER "${OO_PS4_TOOLCHAIN}/bin/clang++${_lso_tool_exe}")
set(CMAKE_AR "${OO_PS4_TOOLCHAIN}/bin/llvm-ar${_lso_tool_exe}")
set(CMAKE_RANLIB "${OO_PS4_TOOLCHAIN}/bin/llvm-ranlib${_lso_tool_exe}")
set(CMAKE_SYSROOT "${OO_PS4_TOOLCHAIN}")

# Mirror the flags the OpenOrbis sample Makefiles use: the toolchain root is
# the sysroot, and the musl-derived headers only expose POSIX/locale APIs
# (locale_t, nanosleep, ...) when a feature-test macro is defined. Strict
# -std=c11/c++20 suppresses the gnu defaults, so define _GNU_SOURCE here.
string(APPEND CMAKE_C_FLAGS_INIT " -D_GNU_SOURCE")
string(APPEND CMAKE_CXX_FLAGS_INIT " -D_GNU_SOURCE")

# The FreeBSD driver class invokes bare `ld` by default; lld must be
# requested explicitly (there is no GNU ld in the OpenOrbis toolchain).
string(APPEND CMAKE_EXE_LINKER_FLAGS_INIT " -fuse-ld=lld")
string(APPEND CMAKE_SHARED_LINKER_FLAGS_INIT " -fuse-ld=lld")
string(APPEND CMAKE_MODULE_LINKER_FLAGS_INIT " -fuse-ld=lld")

# Pin the freestanding FreeBSD-ELF triple so CMake's try-compiles use the
# lld/ELF path instead of probing for an MSVC installation, and build static
# libs during compiler checks — the plugin links against the OpenOrbis stubs
# via link.x, which a hosted try-compile cannot reproduce.
set(CMAKE_C_COMPILER_TARGET x86_64-pc-freebsd12-elf)
set(CMAKE_CXX_COMPILER_TARGET x86_64-pc-freebsd12-elf)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
set(CMAKE_FIND_ROOT_PATH "${CMAKE_SYSROOT}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
