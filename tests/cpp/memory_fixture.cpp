#include "memory_fixture.hpp"
#include "internal.hpp"
#include <cstdlib>
#include <cstring>
#include <iostream>

namespace fixture {
void check(bool value, std::source_location location) {
    if (!value) {
        std::cerr << location.file_name() << " line " << location.line() << " failed\n";
        std::exit(EXIT_FAILURE);
    }
}

namespace {
View shared_view(HANDLE mapping) {
    View view(static_cast<Layout *>(
        MapViewOfFile(mapping, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(Layout))));
    check(view != nullptr);
    return view;
}
void await_state(volatile LONG &state, LONG expected, HANDLE process) {
    const auto deadline = GetTickCount64() + 10000;
    while (InterlockedCompareExchange(&state, 0, 0) != expected) {
        check(GetTickCount64() < deadline);
        check(WaitForSingleObject(process, 1) == WAIT_TIMEOUT);
    }
}
}

int child(const wchar_t *name) {
    OwnedHandle mapping(OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, name));
    check(mapping != nullptr);
    auto view = shared_view(mapping.get());
    SYSTEM_INFO system{};
    GetSystemInfo(&system);
    const auto page = system.dwPageSize;
    auto data = static_cast<std::byte *>(
        VirtualAlloc(nullptr, page * 3, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (!data)
        return EXIT_FAILURE;
    data[0] = std::byte{42};
    constexpr char marker[] = "fixture-token";
    constexpr char embedded[] = "other-fixture-token-example";
    constexpr char16_t wide[] = u"fixture-token";
    std::memcpy(data + 32, marker, sizeof(marker));
    std::memcpy(data + 64, embedded, sizeof(embedded));
    std::memcpy(data + 128, wide, sizeof(wide));
    data[page - 1] = std::byte{73};
    DWORD prior{};
    check(VirtualProtect(data, page, PAGE_READONLY, &prior) != 0);
    check(VirtualProtect(data + page, page, PAGE_NOACCESS, &prior) != 0);
    check(VirtualProtect(data + page * 2, page, PAGE_READWRITE | PAGE_GUARD, &prior) != 0);
    view->base = reinterpret_cast<Address>(data);
    view->image = reinterpret_cast<Address>(GetModuleHandleW(nullptr));
    view->page = page;
    InterlockedExchange(&view->state, 1);
    const auto deadline = GetTickCount64() + 20000;
    while (GetTickCount64() < deadline) {
        const LONG command = InterlockedCompareExchange(&view->command, 0, 0);
        if (command == 2)
            return 0;
        if (command == 1 && view->state == 1) {
            check(VirtualProtect(data, page, PAGE_NOACCESS, &prior) != 0);
            InterlockedExchange(&view->state, 2);
        }
        Sleep(1);
    }
    return 1;
}

Target::Target() {
    const auto name = L"Local\\AgentFixture_" + std::to_wstring(GetCurrentProcessId()) + L"_" +
                      std::to_wstring(GetTickCount64());
    mapping.reset(CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                     sizeof(Layout), name.c_str()));
    check(mapping && GetLastError() != ERROR_ALREADY_EXISTS);
    view = shared_view(mapping.get());
    std::wstring path(32768, L'\0');
    const auto size = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    check(size && size < path.size());
    path.resize(size);
    auto command = L"\"" + path + L"\" child " + name;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    check(CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                         nullptr, nullptr, &startup, &info) != 0);
    process.reset(info.hProcess);
    OwnedHandle thread(info.hThread);
    await_state(view->state, 1, process.get());
}

Target::~Target() {
    if (process)
        stop();
}

ProcessAccess Target::access() const {
    const auto identity = windows::identify(process.get(), {Stage::access, "fixture", "child"});
    check(identity.has_value());
    auto result = open_process(*identity);
    check(result && !result->read_failure);
    return std::move(*result);
}

void Target::protect() {
    InterlockedExchange(&view->command, 1);
    await_state(view->state, 2, process.get());
}

void Target::stop() {
    InterlockedExchange(&view->command, 2);
    check(WaitForSingleObject(process.get(), 10000) == WAIT_OBJECT_0);
    DWORD code{};
    check(GetExitCodeProcess(process.get(), &code) && !code);
    process.reset();
}
}
