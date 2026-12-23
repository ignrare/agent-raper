include(FetchContent)
FetchContent_Declare(imgui
    URL https://codeload.github.com/ocornut/imgui/zip/refs/tags/v1.91.9b
    URL_HASH SHA256=fd37507c8476a6d14cc7c4b352401f31bcbd0f0d995d35390811e968c466f46e
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(imgui)
add_library(ui_backend STATIC
    ${imgui_SOURCE_DIR}/imgui.cpp ${imgui_SOURCE_DIR}/imgui_draw.cpp
    ${imgui_SOURCE_DIR}/imgui_tables.cpp ${imgui_SOURCE_DIR}/imgui_widgets.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_win32.cpp
    ${imgui_SOURCE_DIR}/backends/imgui_impl_dx11.cpp)
target_include_directories(ui_backend SYSTEM PUBLIC ${imgui_SOURCE_DIR})
target_link_libraries(ui_backend PUBLIC d3d11 d3dcompiler dwmapi)
add_library(scan_flow STATIC scan.cpp)
agent_configure_target(scan_flow)
target_link_libraries(scan_flow PUBLIC agent_report shell32)
target_include_directories(scan_flow PUBLIC .)
add_executable(agent_desktop WIN32 desktop.cpp)
agent_configure_target(agent_desktop)
target_link_libraries(agent_desktop PRIVATE scan_flow ui_backend)
set_target_properties(agent_desktop PROPERTIES OUTPUT_NAME "Agent Raper")
install(TARGETS agent_desktop RUNTIME DESTINATION .)
install(FILES "${imgui_SOURCE_DIR}/LICENSE.txt" DESTINATION licenses RENAME DearImGui.txt)
install(FILES ../report/MaterialSymbols.LICENSE DESTINATION licenses)
