add_executable(agent_raper main.cpp)
agent_configure_target(agent_raper)
target_link_libraries(agent_raper PRIVATE agent_core)
