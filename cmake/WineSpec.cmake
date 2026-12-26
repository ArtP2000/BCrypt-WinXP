# Exports from Wine .spec files
#
# wine_spec_exports(<target> <spec file>
#                   MODULE <dll name>
#                   [FORWARD <wine dll> <our dll> ...])
#
# Generates a module definition file from the .spec file and adds it, together
# with the generated stub functions, to <target>:
#
#   @ stdcall Name(...)            ->  Name                (implemented in the sources)
#   @ stdcall Name(...) dll.Func   ->  Name = <our dll>.Func  (forwarded export)
#   @ stub Name                    ->  Name, a stub that raises the same exception
#                                      as Wine's stubs ("unimplemented function")
#
# FORWARD maps the DLL names used by Wine to the names of this project's DLLs,
# e.g. FORWARD bcrypt xprypt. The files are regenerated when the .spec changes.

function(wine_spec_exports target spec)
    cmake_parse_arguments(PARSE_ARGV 2 ARG "" "MODULE" "FORWARD")
    if(NOT ARG_MODULE)
        message(FATAL_ERROR "wine_spec_exports: MODULE is required")
    endif()

    get_filename_component(spec "${spec}" ABSOLUTE)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${spec}")

    set(forward_from)
    set(forward_to)
    list(LENGTH ARG_FORWARD n)
    math(EXPR last "${n} - 1")
    if(n GREATER 0)
        foreach(i RANGE 0 ${last} 2)
            math(EXPR j "${i} + 1")
            list(GET ARG_FORWARD ${i} from)
            list(GET ARG_FORWARD ${j} to)
            list(APPEND forward_from ${from})
            list(APPEND forward_to ${to})
        endforeach()
    endif()

    get_filename_component(module_base "${ARG_MODULE}" NAME_WE)
    set(def "LIBRARY ${module_base}\n\nEXPORTS\n")
    set(stubs "")
    set(stub_count 0)

    file(STRINGS "${spec}" lines)
    foreach(line IN LISTS lines)
        if(line MATCHES "^[ \t]*(#|$)")
            continue()
        endif()
        # "@ <type> [-flags...] <name>[(args)] [target]"
        if(NOT line MATCHES "^@[ \t]+([a-z0-9]+)((([ \t]+-[^ \t]+)*))[ \t]+([A-Za-z_][A-Za-z0-9_]*)(\\([^)]*\\))?([ \t]+([^ \t]+))?")
            message(FATAL_ERROR "${spec}: unsupported line: ${line}")
        endif()
        set(type "${CMAKE_MATCH_1}")
        set(flags "${CMAKE_MATCH_2}")
        set(name "${CMAKE_MATCH_5}")
        set(impl "${CMAKE_MATCH_8}")

        if(flags MATCHES "-arch=")
            message(FATAL_ERROR "${spec}: -arch is not supported: ${line}")
        endif()

        if(type STREQUAL "stub")
            string(APPEND def "    ${name} = xprypt_stub_${name}\n")
            string(APPEND stubs "void xprypt_stub_${name}(void) { unimplemented( \"${name}\" ); }\n")
            math(EXPR stub_count "${stub_count} + 1")
        elseif(type MATCHES "^(stdcall|cdecl|varargs)$")
            if(impl MATCHES "^([^.]+)\\.(.+)$")
                set(dll "${CMAKE_MATCH_1}")
                set(func "${CMAKE_MATCH_2}")
                list(FIND forward_from "${dll}" idx)
                if(idx GREATER -1)
                    list(GET forward_to ${idx} dll)
                endif()
                string(APPEND def "    ${name} = ${dll}.${func}\n")
            elseif(impl)
                string(APPEND def "    ${name} = ${impl}\n")
            else()
                string(APPEND def "    ${name}\n")
            endif()
        else()
            message(FATAL_ERROR "${spec}: unsupported entry type '${type}': ${line}")
        endif()
    endforeach()

    set(out_dir "${CMAKE_CURRENT_BINARY_DIR}/${target}_spec")
    file(MAKE_DIRECTORY "${out_dir}")
    file(CONFIGURE OUTPUT "${out_dir}/${module_base}.def" CONTENT "${def}" @ONLY)
    target_sources(${target} PRIVATE "${out_dir}/${module_base}.def")

    if(stub_count GREATER 0)
        file(CONFIGURE OUTPUT "${out_dir}/stubs.c" CONTENT
"/* Generated from ${spec} - do not edit. */

#include <stdio.h>
#include <windows.h>

#define EXCEPTION_WINE_STUB 0x80000100

/* Same behaviour as Wine's stubs: raise a non-continuable exception. */
static void unimplemented( const char *name )
{
    ULONG_PTR args[2];
    char msg[256];

    _snprintf( msg, sizeof(msg) - 1, \"call to unimplemented function ${ARG_MODULE}.%s\\n\", name );
    msg[sizeof(msg) - 1] = 0;
    OutputDebugStringA( msg );

    args[0] = (ULONG_PTR)\"${ARG_MODULE}\";
    args[1] = (ULONG_PTR)name;
    for (;;) RaiseException( EXCEPTION_WINE_STUB, EXCEPTION_NONCONTINUABLE, 2, args );
}

${stubs}" @ONLY)
        target_sources(${target} PRIVATE "${out_dir}/stubs.c")
    endif()
endfunction()
