add_library(agent_core STATIC application.cpp)
agent_configure_target(agent_core)
target_include_directories(agent_core PUBLIC include)
