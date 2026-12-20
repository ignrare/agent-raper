#include "internal.hpp"

#include <algorithm>
#include <filesystem>
#include <tlhelp32.h>

namespace agent_raper::windows {
bool java_name(const wchar_t *name) {
    return _wcsicmp(name, L"java.exe") == 0 || _wcsicmp(name, L"javaw.exe") == 0;
}

Result<Discovery> enumerate(const ScanControl &control, std::optional<std::span<const DWORD>> scope,
                            Opener open) {
    const Context context{Stage::discovery, "process", "snapshot"};
    OwnedHandle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (snapshot.get() == INVALID_HANDLE_VALUE)
        return std::unexpected(windows_error(context, static_cast<int>(GetLastError())));
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    Discovery result;
    for (BOOL more = Process32FirstW(snapshot.get(), &entry); more;
         more = Process32NextW(snapshot.get(), &entry)) {
        if (auto status = control.checkpoint(context); !status)
            return std::unexpected(status.error());
        const DWORD pid = entry.th32ProcessID;
        if (!java_name(entry.szExeFile) ||
            (scope && std::ranges::find(*scope, pid) == scope->end()))
            continue;
        const Context target{Stage::discovery, "process", std::to_string(pid)};
        OwnedHandle handle(open(query_rights, FALSE, pid));
        if (!handle) {
            auto error = open_error(target, GetLastError());
            error.impact = Impact::reduced_coverage;
            result.unavailable.push_back(std::move(error));
            continue;
        }
        auto identity = identify(handle.get(), target);
        if (!identity) {
            identity.error().impact = Impact::reduced_coverage;
            result.unavailable.push_back(std::move(identity.error()));
            continue;
        }
        if (identity->pid == pid &&
            java_name(std::filesystem::path(identity->executable).filename().c_str()))
            result.candidates.push_back(std::move(*identity));
    }
    const auto code = GetLastError();
    if (code != ERROR_NO_MORE_FILES)
        return std::unexpected(windows_error(context, static_cast<int>(code)));
    return result;
}
}

namespace agent_raper {
Result<Discovery> discover_java(const ScanControl &control) {
    return windows::enumerate(control, std::nullopt, OpenProcess);
}
}
