# Wine's bcrypt.dll and ncrypt.dll for Windows XP, built with MinGW-w64
#
#   xprypt.dll   - dlls/bcrypt  (with SymCrypt from libs/symcrypt)
#   xpcrypn.dll  - dlls/ncrypt  (imports xprypt.dll)
#
#   cmake --preset mingw-x64 && cmake --build --preset mingw-x64   (see CMakePresets.json)
#
# or, with the toolchain's bin folder in PATH:
#
#   cmake -S . -B out/x64 -G Ninja -DCMAKE_C_COMPILER=<mingw64>/bin/gcc.exe
#   cmake --build out/x64

cmake_minimum_required(VERSION 3.21)
project(xprypt LANGUAGES C ASM RC)

if(NOT MINGW)
    message(FATAL_ERROR "xprypt is built with MinGW-w64 (GCC), see README.md")
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(XPRYPT_SYMCRYPT_ASM
       "Use the x86/x64 optimizations of SymCrypt (AES-NI, PCLMULQDQ, SHA, assembler)" ON)
option(XPRYPT_BUILD_TESTS "Build the comparison tests in tests/" ON)

# Same base flags as Wine; -O2 instead of CMake's default -O3
set(CMAKE_C_FLAGS_RELEASE "-O2 -DNDEBUG")
add_compile_options(-fno-strict-aliasing)

include(cmake/WineSpec.cmake)

# Wine sources are compiled against the mingw-w64 headers (see src/xprypt_compat.h)
set(XPRYPT_COMPAT_HEADER ${CMAKE_CURRENT_SOURCE_DIR}/src/xprypt_compat.h)

# Settings shared by the DLLs: Windows XP as the minimum version, no libgcc DLL,
# no "lib" prefix.
function(xprypt_xp_dll target)
    target_include_directories(${target} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    target_compile_options(${target} PRIVATE -Wall)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(version 5.02)   # Windows XP x64 / Server 2003
        set(major 5)
        set(minor 2)
    else()
        set(version 5.01)   # Windows XP
        set(major 5)
        set(minor 1)
        # .def files list undecorated names of stdcall functions
        target_link_options(${target} PRIVATE -Wl,--enable-stdcall-fixup)
    endif()
    target_link_options(${target} PRIVATE
        -static-libgcc
        -Wl,--subsystem,windows:${version}
        -Wl,--major-os-version,${major} -Wl,--minor-os-version,${minor})
    set_target_properties(${target} PROPERTIES
        PREFIX ""
        IMPORT_PREFIX ""
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}
        ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
endfunction()

# Replacement for Wine's debug channels, used by both DLLs
add_library(wine_debug OBJECT src/debug.c)
target_compile_options(wine_debug PRIVATE -Wall)
target_include_directories(wine_debug PUBLIC src)

add_subdirectory(symcrypt)

# xprypt.dll: Wine's bcrypt
add_library(xprypt SHARED
    src/bcrypt_main.c   # Wine's dlls/bcrypt/bcrypt_main.c, unmodified
    src/auditing.c
    src/xstate.c
    src/xprypt.def
    src/xprypt.rc)
set_source_files_properties(src/bcrypt_main.c PROPERTIES
    COMPILE_OPTIONS "-include;${XPRYPT_COMPAT_HEADER}")
target_link_libraries(xprypt PRIVATE symcrypt wine_debug advapi32)
xprypt_xp_dll(xprypt)

# xpcrypn.dll: Wine's ncrypt
add_subdirectory(ncrypt)

# Comparison tests against the DLLs of the system (need Windows 8.1 or later):
#   ctest --preset mingw-x64
if(XPRYPT_BUILD_TESTS)
    enable_testing()
    foreach(test bcrypt_compare ncrypt_compare)
        add_executable(${test} tests/${test}.c)
        target_compile_options(${test} PRIVATE -Wall "SHELL:-include ${XPRYPT_COMPAT_HEADER}")
        target_link_options(${test} PRIVATE -static-libgcc)
        set_target_properties(${test} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    endforeach()
    add_test(NAME bcrypt_compare COMMAND bcrypt_compare $<TARGET_FILE:xprypt>)
    add_test(NAME ncrypt_compare COMMAND ncrypt_compare $<TARGET_FILE:xpcrypn>)
endif()
