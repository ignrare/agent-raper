find_program(CARGO_EXECUTABLE cargo HINTS "$ENV{USERPROFILE}/.cargo/bin" REQUIRED)
set(rust_manifest "${PROJECT_SOURCE_DIR}/rust/Cargo.toml")
set(rust_output "${CMAKE_BINARY_DIR}/cargo")
set(rust_target "x86_64-pc-windows-msvc")
set(rust_profile "$<IF:$<CONFIG:Debug>,debug,release>")
set(parser_library "${rust_output}/${rust_target}/${rust_profile}/agent_parser.lib")

add_custom_target(build_parser
    COMMAND "${CARGO_EXECUTABLE}" build --locked --manifest-path "${rust_manifest}"
        --target "${rust_target}" --target-dir "${rust_output}" "$<$<NOT:$<CONFIG:Debug>>:--release>"
    WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
    BYPRODUCTS "${parser_library}"
    COMMAND_EXPAND_LISTS VERBATIM)

add_library(agent_parser INTERFACE)
add_dependencies(agent_parser build_parser)
target_link_libraries(agent_parser INTERFACE "${parser_library}"
    kernel32 ntdll userenv ws2_32 dbghelp)

add_test(NAME rust_unit COMMAND "${CARGO_EXECUTABLE}" test --locked
    --manifest-path "${rust_manifest}" --target "${rust_target}" --target-dir "${rust_output}"
    WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
