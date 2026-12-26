# SymCrypt static library, built the way Wine builds libs/symcrypt.
#
# The source list is read from Makefile.in, so updating this directory from
# Wine needs no changes here. The assembler files (lib/<arch>/*.S) are the
# GNU as sources that Wine uses.

file(READ Makefile.in _symcrypt_makefile)
string(REGEX MATCHALL "lib/[A-Za-z0-9_./-]+\\.[cS]" _symcrypt_files "${_symcrypt_makefile}")

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(_symcrypt_arch amd64)
else()
    set(_symcrypt_arch i386)
endif()

set(_symcrypt_sources)
foreach(_file IN LISTS _symcrypt_files)
    if(_file MATCHES "^lib/([a-z0-9]+)/")
        if(XPRYPT_SYMCRYPT_ASM AND CMAKE_MATCH_1 STREQUAL _symcrypt_arch)
            list(APPEND _symcrypt_sources ${_file})
        endif()
    else()
        list(APPEND _symcrypt_sources ${_file})
    endif()
endforeach()

add_library(symcrypt STATIC ${_symcrypt_sources})
target_include_directories(symcrypt PUBLIC inc PRIVATE lib)
target_compile_definitions(symcrypt PRIVATE SYMCRYPT_PLATFORM_WINE=1)
if(XPRYPT_SYMCRYPT_ASM)
    # symcrypt_internal.h only enables the CPU-specific code for Wine's PE build;
    # otherwise it sets SYMCRYPT_IGNORE_PLATFORM. This changes structure layouts,
    # so it is a PUBLIC definition: xprypt must be compiled with the same value.
    target_compile_definitions(symcrypt PUBLIC __WINE_PE_BUILD)
endif()

# GetEnabledXStateFeatures does not exist on Windows XP (see src/xstate.h)
set_source_files_properties(lib/env_windowsUserModeWin8_1.c PROPERTIES
    COMPILE_OPTIONS "-include;${PROJECT_SOURCE_DIR}/src/xstate.h")

# Definitions that Wine's headers provide and mingw-w64 lacks
target_compile_options(symcrypt PRIVATE
    "$<$<COMPILE_LANGUAGE:C>:SHELL:-include ${CMAKE_CURRENT_SOURCE_DIR}/mingw/symcrypt_mingw.h>")

# SymCrypt is always optimized, as in Wine (whose default CFLAGS are -g -O2).
# With GCC 16 for i686, lib/aes-xmm.c (AES-NI code) gives wrong results at -O0,
# so Debug builds use -O0 only for the xprypt sources.
target_compile_options(symcrypt PRIVATE $<$<CONFIG:Debug>:-O2>)
