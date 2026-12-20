add_library(agent_core STATIC application.cpp)
target_compile_features(agent_core PUBLIC cxx_std_23)
target_include_directories(agent_core PUBLIC include)
