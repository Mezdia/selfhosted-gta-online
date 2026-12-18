cmake_minimum_required(VERSION 3.16)

project(lso_plugin LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)

set(LSO_CORE_SOURCES
    source/core/config.cpp
    source/core/descriptor.cpp
    source/core/hex.cpp
    source/core/json.cpp
    source/core/patch.cpp
    source/core/pattern.cpp
    source/core/version.cpp
)

# Wire-protocol primitives ported from the Node reference implementation.
set(LSO_PRIMITIVES_SOURCES
    source/core/b64.cpp
    source/core/sha1.cpp
    source/core/sha256.cpp
    source/core/json_writer.cpp
    source/core/xmlbuilder.cpp
    source/core/rc4codec.cpp
    source/core/useragent.cpp
    source/core/formdata.cpp
    source/core/statscodec.cpp
)

set(LSO_DB_SOURCES
    source/db/paths.cpp
    source/db/database.cpp
    source/db/vfs_ps4.cpp
)

set(LSO_SERVER_SOURCES
    source/server/httpserver.cpp
    source/server/middleware.cpp
    source/server/notify.cpp
    source/server/router.cpp
    source/server/responders.cpp
    source/server/runtime.cpp
)

set(LSO_HANDLER_SOURCES
    source/handlers/authNp.cpp
    source/handlers/localAuth.cpp
    source/handlers/tunables.cpp
    source/handlers/saves.cpp
    source/handlers/profilestats.cpp
    source/handlers/matchmaking.cpp
    source/handlers/presence.cpp
    source/handlers/ugc.cpp
    source/handlers/social.cpp
    source/handlers/misc.cpp
    source/handlers/p2pcert.cpp
)

set(LSO_THIRD_PARTY_SOURCES
    third_party/sqlite/sqlite3.c
    third_party/miniz/miniz_tinfl.c
    third_party/uECC/uECC.c
)

# SQLite is only driven through the PS4 VFS on console; the host build uses the
# default OS VFS.
set(LSO_SQLITE_DEFINES
    SQLITE_OMIT_LOAD_EXTENSION=1
    SQLITE_OMIT_DEPRECATED=1
    SQLITE_DQS=0
    SQLITE_THREADSAFE=1
    SQLITE_DEFAULT_WAL_SYNCHRONOUS=1
    SQLITE_DEFAULT_MEMSTATUS=0
    SQLITE_MAX_EXPR_DEPTH=0
    SQLITE_ENABLE_EXPRESS_COMMENT=1
)

add_library(lso_core STATIC ${LSO_CORE_SOURCES})
target_include_directories(lso_core PUBLIC include)
target_compile_options(lso_core PRIVATE -Wall -Wextra -Wpedantic)

option(LSO_BUILD_RUNTIME "Build the embedded runtime (primitives, DB, server, handlers)" ON)

if(LSO_BUILD_RUNTIME)
    add_library(lso_runtime STATIC
        ${LSO_PRIMITIVES_SOURCES}
        ${LSO_DB_SOURCES}
        ${LSO_SERVER_SOURCES}
        ${LSO_HANDLER_SOURCES}
        ${LSO_THIRD_PARTY_SOURCES}
    )
    target_include_directories(lso_runtime PUBLIC
        include
        third_party/sqlite
        third_party/miniz
        third_party/uECC
    )
    target_compile_definitions(lso_runtime PUBLIC ${LSO_SQLITE_DEFINES})
    # -Wno-unused-parameter: every handler shares the uniform
    # (RequestContext, Response) signature even when it ignores the context.
    target_compile_options(lso_runtime PRIVATE -Wall -Wextra -Wno-unused-parameter)
    # The C third-party sources are not held to the C++ warning level.
    set_source_files_properties(${LSO_THIRD_PARTY_SOURCES} PROPERTIES COMPILE_OPTIONS "-w")
    target_link_libraries(lso_runtime PUBLIC lso_core)
    if(WIN32)
        target_link_libraries(lso_runtime PUBLIC ws2_32)
    endif()
endif()

option(LSO_BUILD_TESTS "Build host-side core tests" ON)

if(LSO_BUILD_TESTS)
    enable_testing()
    add_executable(lso_core_tests tests/core_tests.cpp)
    target_link_libraries(lso_core_tests PRIVATE lso_core)
    target_compile_options(lso_core_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME lso_core_tests COMMAND lso_core_tests)

    if(LSO_BUILD_RUNTIME)
        add_executable(lso_prim_tests tests/prim_tests.cpp)
        target_link_libraries(lso_prim_tests PRIVATE lso_runtime)
        target_compile_options(lso_prim_tests PRIVATE -Wall -Wextra)
        add_test(NAME lso_prim_tests COMMAND lso_prim_tests)

        add_executable(lso_db_test tests/db_test.cpp)
        target_link_libraries(lso_db_test PRIVATE lso_runtime)
        target_compile_options(lso_db_test PRIVATE -Wall -Wextra)
        add_test(NAME lso_db_test COMMAND lso_db_test)

        add_executable(lso_server_test tests/server_test.cpp)
        target_link_libraries(lso_server_test PRIVATE lso_runtime)
        target_compile_options(lso_server_test PRIVATE -Wall -Wextra)
        add_test(NAME lso_server_test COMMAND lso_server_test)

        add_executable(lso_endpoint_test tests/endpoint_test.cpp)
        target_link_libraries(lso_endpoint_test PRIVATE lso_runtime)
        target_compile_options(lso_endpoint_test PRIVATE -Wall -Wextra)
        add_test(NAME lso_endpoint_test COMMAND lso_endpoint_test)
    endif()

    # The patch-host test is fully portable (in-memory buffers only); it
    # used to hide behind the NOT WIN32 gate below, which is how the
    # URL-truncation regression survived unnoticed on Windows hosts.
    add_executable(lso_patch_host_test
        tests/patch_host_test.cpp
        source/ps4/patch_host.cpp
        source/ps4/patch_bytes.cpp
        source/ps4/log.cpp
    )
    target_include_directories(lso_patch_host_test PRIVATE include)
    target_link_libraries(lso_patch_host_test PRIVATE lso_core)
    target_compile_options(lso_patch_host_test PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME lso_patch_host_test COMMAND lso_patch_host_test)

    # The auth host test uses POSIX sockets and a shell driver; it runs
    # on CI (Linux) and developer Unix setups but not on Windows hosts.
    if(NOT WIN32)
        add_executable(lso_auth_host_test
            tests/auth_host_test.cpp
            source/ps4/auth.cpp
            source/ps4/log.cpp
            source/ps4/platform.cpp
        )
        target_include_directories(lso_auth_host_test PRIVATE include)
        target_link_libraries(lso_auth_host_test PRIVATE lso_core)
        target_compile_options(lso_auth_host_test PRIVATE -Wall -Wextra -Wpedantic)
        add_test(
            NAME lso_auth_host_test
            COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/run-auth-test.sh $<TARGET_FILE:lso_auth_host_test>
        )

    endif()
endif()

option(LSO_BUILD_PS4 "Build the PS4 plugin (requires the OpenOrbis toolchain)" OFF)

if(LSO_BUILD_PS4)
    if(NOT DEFINED ENV{OO_PS4_TOOLCHAIN})
        message(FATAL_ERROR "OO_PS4_TOOLCHAIN is not set")
    endif()

    # The auxiliary static targets compile the same portable sources as the
    # plugin; under the cross build they need the OpenOrbis/libc++ headers as
    # well (the OpenOrbis clang fork adds them automatically, vanilla LLVM
    # does not).
    target_include_directories(lso_core SYSTEM PRIVATE
        $ENV{OO_PS4_TOOLCHAIN}/include
        $ENV{OO_PS4_TOOLCHAIN}/include/c++/v1
    )
    # The portable sources branch on __ORBIS__ for socket/fs shims; the
    # auxiliary targets must take the same branches as the plugin.
    target_compile_definitions(lso_core PRIVATE __ORBIS__)
    if(TARGET lso_runtime)
        target_include_directories(lso_runtime SYSTEM PRIVATE
            $ENV{OO_PS4_TOOLCHAIN}/include
            $ENV{OO_PS4_TOOLCHAIN}/include/c++/v1
        )
        target_compile_definitions(lso_runtime PRIVATE __ORBIS__)
    endif()

    set(PS4_SOURCES
        source/ps4/module.cpp
        source/ps4/log.cpp
        source/ps4/platform.cpp
        source/ps4/libc_compat.cpp
        source/ps4/auth.cpp
        source/ps4/patch_host.cpp
        source/ps4/patch_bytes.cpp
        source/ps4/hooks.cpp
    )

    add_executable(LSOPlugin
        ${LSO_CORE_SOURCES}
        ${LSO_PRIMITIVES_SOURCES}
        ${LSO_DB_SOURCES}
        ${LSO_SERVER_SOURCES}
        ${LSO_HANDLER_SOURCES}
        ${LSO_THIRD_PARTY_SOURCES}
        ${PS4_SOURCES}
    )
    target_include_directories(LSOPlugin PRIVATE
        include
        third_party/sqlite
        third_party/miniz
        third_party/uECC
        $ENV{OO_PS4_TOOLCHAIN}/include
        $ENV{OO_PS4_TOOLCHAIN}/include/c++/v1
    )
    target_compile_definitions(LSOPlugin PRIVATE
        __ORBIS__
        SQLITE_OS_OTHER=1
        SQLITE_OMIT_WAL=1
        SQLITE_TEMP_STORE=1
        SQLITE_DISABLE_LFS=1
        # OS_OTHER bootstrap: sqlite3_initialize() calls sqlite3MemdbInit(),
        # which returns SQLITE_ERROR when no default VFS exists yet. With
        # OS_OTHER there is no built-in VFS, and our VFS is registered only
        # AFTER initialize returns (sqlite3_vfs_register calls initialize
        # first) — a chicken-and-egg that fails every open with rc=1. We never
        # use deserialize/memdb, so compile it out entirely.
        SQLITE_OMIT_DESERIALIZE=1
    )
    target_compile_options(LSOPlugin PRIVATE
        -fPIC
        -funwind-tables
        -nostdlib
        -target x86_64-pc-freebsd12-elf
        -O2
        -Wall
        -Wextra
    )
    target_link_options(LSOPlugin PRIVATE
        -nostdlib
        -target x86_64-pc-freebsd12-elf
        -Wl,-pie
        -Wl,--script=$ENV{OO_PS4_TOOLCHAIN}/link.x
        -Wl,--eh-frame-hdr
        # The FreeBSD triple makes lld synthesize a PT_INTERP pointing at
        # /libexec/ld-elf.so.1; SPRX modules must not carry one.
        -Wl,--no-dynamic-linker
        # lld's separate-code default splits the image into several PT_LOADs;
        # create-fself rewrites every RW PT_LOAD with the same data-segment
        # values, so the input must carry exactly one RX and one RW load.
        -Wl,-z,noseparate-code
        # SceLibcInternal itself imports getaddrinfo/freeaddrinfo from a
        # resolver module the game may not have loaded; lld would refuse the
        # link over those propagated DSO symbols.
        -Wl,--allow-shlib-undefined
        # create-fself zeroes e_entry for libraries (ET_SCE_DYNAMIC), so the
        # loader starts the PRX by looking up the exported module_start symbol
        # instead. PIE executables do not export globals by default —
        # --export-dynamic puts module_start/module_stop into .dynsym.
        -Wl,--export-dynamic
        -Wl,-e,module_start
        -Wl,-soname,LSOPlugin.prx
        -Wl,--gc-sections
    )
    target_link_directories(LSOPlugin PRIVATE $ENV{OO_PS4_TOOLCHAIN}/lib)
    # Link only what the code actually references: PS4 resolves every NEEDED
    # entry against modules loaded in the game process at plugin-load time.
    # (create-felf records a NEEDED for every stub .so on the command line,
    # so unused Sce* stubs here would break loading on games that never
    # loaded them.)
    #
    # libc comes from SceLibcInternal (the game's own libc — the same malloc
    # the process already uses) instead of the static musl libc.a: the static
    # heap bootstrap (musl malloc → __mmap → mmap) faulted on first
    # allocation inside the game process, which is how working GoldHEN
    # plugins link too. POSIX names (open/read/socket/pthread_*) come from
    # libkernel; c++ remains the static libc++.
    target_link_libraries(LSOPlugin PRIVATE
        c++
        kernel
        SceLibcInternal
    )
    set_target_properties(LSOPlugin PROPERTIES SKIP_BUILD_RPATH TRUE)
    set_target_properties(LSOPlugin PROPERTIES PREFIX "" SUFFIX ".elf" OUTPUT_NAME "LSOPlugin")

    find_program(CREATE_FSELF
        NAMES create-fself
        HINTS
            $ENV{OO_PS4_TOOLCHAIN}/bin
            $ENV{OO_PS4_TOOLCHAIN}/bin/windows
            $ENV{OO_PS4_TOOLCHAIN}/bin/linux
            $ENV{OO_PS4_TOOLCHAIN}/bin/macos
        NO_DEFAULT_PATH
    )
    if(CREATE_FSELF)
        add_custom_command(
            TARGET LSOPlugin POST_BUILD
            COMMAND ${CREATE_FSELF}
                -in $<TARGET_FILE:LSOPlugin>
                --out ${CMAKE_CURRENT_BINARY_DIR}/LSOPlugin.oelf
                --lib ${CMAKE_CURRENT_BINARY_DIR}/LSOPlugin.prx
                --paid 0x3800000000000011
            COMMENT "Creating LSOPlugin.prx with create-fself"
        )
    else()
        message(WARNING "create-fself was not found; the ELF will be built but not packaged as PRX")
    endif()
endif()
