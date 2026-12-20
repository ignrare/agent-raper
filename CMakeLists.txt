cmake_minimum_required(VERSION 3.25)
project(agent_raper LANGUAGES CXX)

add_subdirectory(cpp/core)
add_subdirectory(cpp/cli)

enable_testing()
add_test(NAME cli_smoke COMMAND agent_raper)
set_tests_properties(cli_smoke PROPERTIES PASS_REGULAR_EXPRESSION "Agent Raper")
