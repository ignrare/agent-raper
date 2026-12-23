cmake_minimum_required(VERSION 3.25)
project(agent_raper LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>$<$<NOT:$<CONFIG:Release>>:DLL>")

option(AGENT_ENABLE_ASAN "Enable MSVC AddressSanitizer for RelWithDebInfo" OFF)
include(cmake/BuildOptions.cmake)
enable_testing()
include(cmake/Rust.cmake)

add_subdirectory(cpp/core)
add_subdirectory(cpp/platform/windows)
add_subdirectory(cpp/hotspot)
add_subdirectory(cpp/report)
add_subdirectory(cpp/cli)
add_subdirectory(cpp/gui)

add_subdirectory(tests/cpp)
add_test(NAME cli_smoke COMMAND agent_raper)
set_tests_properties(cli_smoke PROPERTIES PASS_REGULAR_EXPRESSION "Agent Raper")
