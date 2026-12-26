# xpcrypn.dll: Wine's dlls/ncrypt, unmodified.
#
# main.c, ncrypt.spec and Makefile.in come from Wine. The exports are generated
# from ncrypt.spec (see cmake/WineSpec.cmake); the BCrypt functions that Wine's
# ncrypt forwards to bcrypt.dll are forwarded to xprypt.dll.

add_library(xpcrypn SHARED main.c xpcrypn.rc)
set_source_files_properties(main.c PROPERTIES
    COMPILE_OPTIONS "-include;${XPRYPT_COMPAT_HEADER}")
target_link_libraries(xpcrypn PRIVATE xprypt wine_debug)
wine_spec_exports(xpcrypn ncrypt.spec MODULE xpcrypn.dll FORWARD bcrypt xprypt)
xprypt_xp_dll(xpcrypn)
