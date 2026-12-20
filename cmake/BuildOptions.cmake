if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "Use a 64-bit MSVC toolchain.")
endif()

if(AGENT_ENABLE_ASAN)
    if(NOT CMAKE_CONFIGURATION_TYPES STREQUAL "RelWithDebInfo")
        message(FATAL_ERROR "Use the windows-asan preset for AddressSanitizer.")
    endif()
    get_filename_component(compiler_directory "${CMAKE_CXX_COMPILER}" DIRECTORY)
    find_file(asan_runtime clang_rt.asan_dynamic-x86_64.dll
        PATHS "${compiler_directory}" NO_DEFAULT_PATH NO_CACHE REQUIRED)
endif()

function(agent_configure_target target)
    target_compile_options(${target} PRIVATE /W4 /WX /permissive- /utf-8 /Zc:__cplusplus /Brepro)
    get_target_property(target_type ${target} TYPE)
    if(target_type STREQUAL "EXECUTABLE")
        target_link_options(${target} PRIVATE /WX /INCREMENTAL:NO /Brepro)
    endif()

    if(AGENT_ENABLE_ASAN)
        target_compile_options(${target} PRIVATE /fsanitize=address)
        if(target_type STREQUAL "EXECUTABLE")
            add_custom_command(TARGET ${target} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${asan_runtime}" "$<TARGET_FILE_DIR:${target}>"
                VERBATIM)
        endif()
    endif()
endfunction()
