add_executable(core_tests core_tests.cpp)
agent_configure_target(core_tests)
target_link_libraries(core_tests PRIVATE agent_core)
target_include_directories(core_tests PRIVATE "${PROJECT_SOURCE_DIR}/cpp/core")
add_test(NAME core_contracts COMMAND core_tests)

find_package(Java 1.8 REQUIRED COMPONENTS Development)
find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
add_executable(process_tests process_tests.cpp)
agent_configure_target(process_tests)
target_link_libraries(process_tests PRIVATE agent_hotspot)
target_include_directories(process_tests PRIVATE "${PROJECT_SOURCE_DIR}/cpp/platform/windows")
add_test(NAME clean_java_processes
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/integration/processes.py"
        "${Java_JAVAC_EXECUTABLE}" "${Java_JAVA_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/java/CleanFixture.java" "$<TARGET_FILE:process_tests>")
set_tests_properties(clean_java_processes PROPERTIES TIMEOUT 110)

add_executable(memory_tests memory_tests.cpp memory_fixture.cpp)
agent_configure_target(memory_tests)
target_link_libraries(memory_tests PRIVATE agent_hotspot)
target_include_directories(memory_tests PRIVATE "${PROJECT_SOURCE_DIR}/cpp/platform/windows")
add_test(NAME memory_contracts COMMAND memory_tests)
add_test(NAME process_exit_stress COMMAND memory_tests stress)
set_tests_properties(memory_contracts process_exit_stress PROPERTIES TIMEOUT 90)

add_executable(hotspot_tests hotspot_tests.cpp)
agent_configure_target(hotspot_tests)
target_link_libraries(hotspot_tests PRIVATE agent_hotspot)
target_include_directories(hotspot_tests PRIVATE "${PROJECT_SOURCE_DIR}/cpp/hotspot" "${PROJECT_SOURCE_DIR}/cpp/core")
add_test(NAME hotspot_contracts COMMAND hotspot_tests)

add_executable(agent_tests agent_tests.cpp)
agent_configure_target(agent_tests)
target_link_libraries(agent_tests PRIVATE agent_hotspot)
target_include_directories(agent_tests PRIVATE "${PROJECT_SOURCE_DIR}/cpp/platform/windows"
    "${PROJECT_SOURCE_DIR}/cpp/hotspot")
add_test(NAME agent_contracts COMMAND agent_tests)
add_test(NAME live_agent_fixtures
    COMMAND "${Python3_EXECUTABLE}" -B "${PROJECT_SOURCE_DIR}/tests/integration/agents.py"
        "${Java_JAVAC_EXECUTABLE}" "${Java_JAVA_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/tests/java/CleanFixture.java" "$<TARGET_FILE:agent_tests>")
set_tests_properties(live_agent_fixtures PROPERTIES TIMEOUT 270)

add_executable(history_tests history_tests.cpp)
agent_configure_target(history_tests)
target_link_libraries(history_tests PRIVATE agent_hotspot)
target_include_directories(history_tests PRIVATE "${PROJECT_SOURCE_DIR}/cpp/hotspot")
add_test(NAME history_contracts COMMAND history_tests)


add_executable(evidence_tests evidence_tests.cpp)
agent_configure_target(evidence_tests)
target_link_libraries(evidence_tests PRIVATE agent_hotspot)
target_include_directories(evidence_tests PRIVATE "${PROJECT_SOURCE_DIR}/cpp/hotspot")
add_test(NAME evidence_contracts COMMAND evidence_tests)

add_executable(report_tests report_tests.cpp)
agent_configure_target(report_tests)
target_link_libraries(report_tests PRIVATE agent_report)
target_include_directories(report_tests PRIVATE "${PROJECT_SOURCE_DIR}/cpp/report")
add_test(NAME offline_report COMMAND "${Python3_EXECUTABLE}" -B
    "${PROJECT_SOURCE_DIR}/tests/integration/report.py" "$<TARGET_FILE:report_tests>")
set_tests_properties(offline_report PROPERTIES LABELS report_fixture TIMEOUT 30)
add_test(NAME desktop_render COMMAND agent_desktop --self-test)
add_executable(flow_tests flow_tests.cpp)
agent_configure_target(flow_tests)
target_link_libraries(flow_tests PRIVATE scan_flow)
add_test(NAME desktop_flow COMMAND "${Python3_EXECUTABLE}" -B
    "${PROJECT_SOURCE_DIR}/tests/integration/processes.py"
    "${Java_JAVAC_EXECUTABLE}" "${Java_JAVA_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/java/CleanFixture.java" "$<TARGET_FILE:flow_tests>")
set_tests_properties(desktop_flow desktop_render PROPERTIES TIMEOUT 120)
find_program(NODE_EXECUTABLE node REQUIRED)
add_test(NAME report_views COMMAND "${NODE_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/integration/views.js" "${PROJECT_SOURCE_DIR}/cpp/report/shell.html")
set_tests_properties(report_views PROPERTIES LABELS report_fixture TIMEOUT 30)
