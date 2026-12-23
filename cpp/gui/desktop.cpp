#include "scan.hpp"
#include <backends/imgui_impl_dx11.h>
#include <backends/imgui_impl_win32.h>
#include <d3d11.h>
#include <format>
#include <imgui.h>
#include <wrl/client.h>
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);
namespace {
using namespace agent_raper::gui;
using Microsoft::WRL::ComPtr;
struct Graphics {
    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    ComPtr<IDXGISwapChain> swap;
    ComPtr<ID3D11RenderTargetView> target;
    bool init(HWND window) {
        DXGI_SWAP_CHAIN_DESC desc{};
        desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        desc.BufferCount = 2;
        desc.OutputWindow = window;
        desc.SampleDesc.Count = 1;
        desc.Windowed = TRUE;
        for (auto driver : {D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP}) {
            if (SUCCEEDED(D3D11CreateDeviceAndSwapChain(nullptr, driver, nullptr, 0, nullptr, 0,
                                                        D3D11_SDK_VERSION, &desc, &swap, &device,
                                                        nullptr, &context)))
                break;
        }
        ComPtr<ID3D11Texture2D> texture;
        return swap && SUCCEEDED(swap->GetBuffer(0, IID_PPV_ARGS(&texture))) &&
               SUCCEEDED(device->CreateRenderTargetView(texture.Get(), nullptr, &target));
    }
};
LRESULT CALLBACK procedure(HWND window, UINT msg, WPARAM w, LPARAM l) {
    if (ImGui_ImplWin32_WndProcHandler(window, msg, w, l))
        return 1;
    if (msg == WM_CLOSE) {
        PostQuitMessage(0);
        return 0;
    }
    if (msg == WM_NCHITTEST) {
        POINT p{static_cast<short>(LOWORD(l)), static_cast<short>(HIWORD(l))};
        ScreenToClient(window, &p);
        if (p.y < 42 && p.x < 510)
            return HTCAPTION;
    }
    return DefWindowProcW(window, msg, w, l);
}
void icon(ImVec2 center, float size, std::initializer_list<ImVec2> points) {
    auto draw = ImGui::GetWindowDrawList();
    for (auto p : points)
        draw->PathLineTo(
            {center.x + (p.x - 480) * size / 960, center.y + (p.y + 480) * size / 960});
    draw->PathFillConcave(IM_COL32_WHITE);
}
void frame(HWND window, Flow &flow) {
    ImGui::SetNextWindowPos({0, 0});
    ImGui::SetNextWindowSize({600, 338});
    ImGui::Begin("Agent Raper", nullptr,
                 ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                     ImGuiWindowFlags_NoSavedSettings);
    ImGui::SetCursorPos({18, 13});
    ImGui::TextUnformatted("Agent Raper");
    ImGui::SetCursorPos({514, 4});
    if (ImGui::Button("##minimize", {38, 34}))
        ShowWindow(window, SW_MINIMIZE);
    icon({533, 21}, 20, {{200, -440}, {200, -520}, {760, -520}, {760, -440}});
    ImGui::SetCursorPos({556, 4});
    if (ImGui::Button("##close", {38, 34}) || ImGui::IsKeyPressed(ImGuiKey_Escape))
        PostQuitMessage(0);
    icon({575, 21}, 20,
         {{256, -200},
          {200, -256},
          {424, -480},
          {200, -704},
          {256, -760},
          {480, -536},
          {704, -760},
          {760, -704},
          {536, -480},
          {760, -256},
          {704, -200},
          {480, -424}});
    const auto phase = flow.phase.load();
    if (phase == Phase::selecting) {
        ImGui::SetCursorPos({110, 74});
        ImGui::BeginChild("Processes", {380, 210});
        for (const auto &item : flow.choices) {
            auto name = std::format("Java    PID {}", item.pid);
            if (ImGui::Selectable(name.c_str())) {
                flow.start(item);
                break;
            }
        }
        ImGui::EndChild();
    } else {
        const bool done = phase == Phase::completed;
        if (done)
            icon({300, 111}, 36,
                 {{382, -240}, {154, -468}, {211, -525}, {382, -354}, {749, -721}, {806, -664}});
        ImGui::SetCursorPos({220, 147});
        ImGui::BeginDisabled(phase == Phase::scanning);
        ImGui::PushStyleColor(ImGuiCol_Button, IM_COL32(240, 240, 240, 255));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, IM_COL32_WHITE);
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, IM_COL32(190, 190, 190, 255));
        ImGui::PushStyleColor(ImGuiCol_Text, IM_COL32_BLACK);
        bool pressed = ImGui::Button(done ? "View Report" : "Scan", {160, 44});
        ImGui::PopStyleColor(4);
        ImGui::EndDisabled();
        if (phase != Phase::scanning && !flow.message.empty()) {
            const auto width = ImGui::CalcTextSize(flow.message.c_str(), nullptr, false, 554.f).x;
            ImGui::SetCursorPos({300 - width / 2, 224});
            ImGui::PushTextWrapPos(578);
            ImGui::TextUnformatted(flow.message.c_str());
            ImGui::PopTextWrapPos();
        }
        ImGui::SetCursorPos({220, 207});
        ImGui::ProgressBar(static_cast<float>(flow.progress.load()) / 100.f, {160, 3}, "");
        if (pressed) {
            if (done) {
                if (!launch(flow.report))
                    flow.message = "Cannot open report.";
            } else
                flow.start();
        }
    }
    ImGui::End();
}
}
int WINAPI wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE, _In_ PWSTR command, _In_ int) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    WNDCLASSW wc{};
    wc.lpfnWndProc = procedure;
    wc.hInstance = instance;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.lpszClassName = L"AgentRaperDesktop";
    if (!RegisterClassW(&wc))
        return 1;
    HWND window = CreateWindowW(
        wc.lpszClassName, L"Agent Raper", WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
        (GetSystemMetrics(SM_CXSCREEN) - 600) / 2, (GetSystemMetrics(SM_CYSCREEN) - 338) / 2, 600,
        338, nullptr, nullptr, instance, nullptr);
    Graphics graphics;
    if (!window || !graphics.init(window))
        return 2;
    ImGui::CreateContext();
    auto &io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    char root[MAX_PATH]{};
    if (!GetWindowsDirectoryA(root, MAX_PATH))
        return 3;
    auto font = std::string(root) + "\\Fonts\\segoeui.ttf";
    if (!io.Fonts->AddFontFromFileTTF(font.c_str(), 17))
        return 3;
    auto &style = ImGui::GetStyle();
    style.WindowBorderSize = 0;
    style.FrameRounding = 7;
    style.Colors[ImGuiCol_WindowBg] = {0, 0, 0, 1};
    style.Colors[ImGuiCol_Button] = {0, 0, 0, 1};
    style.Colors[ImGuiCol_ButtonHovered] = {.12f, .12f, .12f, 1};
    style.Colors[ImGuiCol_ButtonActive] = {.18f, .18f, .18f, 1};
    style.Colors[ImGuiCol_PlotHistogram] = {1, 1, 1, 1};
    style.Colors[ImGuiCol_FrameBg] = {.16f, .16f, .16f, 1};
    if (!ImGui_ImplWin32_Init(window) ||
        !ImGui_ImplDX11_Init(graphics.device.Get(), graphics.context.Get()))
        return 4;
    auto args = std::wstring_view(command);
    bool test =
        args.starts_with(L"--self-test") && args.substr(11).find_first_not_of(L" \t") == args.npos;
    if (!test)
        ShowWindow(window, SW_SHOW);
    Flow flow;
    int status = 0;
    for (;;) {
        MSG msg{};
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT)
                break;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (msg.message == WM_QUIT)
            break;
        if (!test && IsIconic(window)) {
            WaitMessage();
            continue;
        }
        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();
        frame(window, flow);
        ImGui::Render();
        const float black[4] = {0, 0, 0, 1};
        graphics.context->OMSetRenderTargets(1, graphics.target.GetAddressOf(), nullptr);
        graphics.context->ClearRenderTargetView(graphics.target.Get(), black);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        if (FAILED(graphics.swap->Present(1, 0)))
            status = 5;
        if (test && (io.DisplaySize.x != 600 || io.DisplaySize.y != 338 ||
                     ImGui::GetDrawData()->TotalVtxCount == 0))
            status = 6;
        if (test || status)
            break;
        Sleep(10);
    }
    flow.worker.request_stop();
    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    DestroyWindow(window);
    return status;
}
