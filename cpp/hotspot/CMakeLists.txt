add_library(agent_hotspot STATIC runtime.cpp image.cpp fields.cpp collectors.cpp
    layouts.cpp records.cpp arguments.cpp history.cpp native.cpp signatures.cpp
    evidence.cpp cases.cpp rules.cpp)
agent_configure_target(agent_hotspot)
target_link_libraries(agent_hotspot PUBLIC agent_windows PRIVATE version)
target_include_directories(agent_hotspot PUBLIC include PRIVATE ../core)
