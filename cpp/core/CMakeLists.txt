add_library(agent_core STATIC application.cpp result.cpp parser.cpp)
target_link_libraries(agent_core PRIVATE agent_parser)
agent_configure_target(agent_core)
target_include_directories(agent_core PUBLIC include)
