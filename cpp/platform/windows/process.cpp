#include "internal.hpp"

namespace agent_raper::windows {
Diagnostic open_error(const Context &context, DWORD code) {
    auto error = windows_error(context, static_cast<int>(code));
    if (code == ERROR_INVALID_PARAMETER) {
        error.id = Error::target_exited;
        error.message = "The process is no longer available.";
    }
    return error;
}

Result<ProcessIdentity> identify(HANDLE handle, const Context &context) {
    auto failed = [&]() {
        return std::unexpected(windows_error(context, static_cast<int>(GetLastError())));
    };
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(handle, &created, &exited, &kernel, &user))
        return failed();
    std::wstring path(32768, L'\0');
    DWORD length = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(handle, 0, path.data(), &length))
        return failed();
    path.resize(length);
    USHORT machine{}, native{};
    if (!IsWow64Process2(handle, &machine, &native))
        return failed();
    const DWORD pid = GetProcessId(handle);
    if (!pid)
        return failed();
    const auto state = WaitForSingleObject(handle, 0);
    if (state == WAIT_FAILED)
        return failed();
    if (state != WAIT_TIMEOUT)
        return std::unexpected(Diagnostic{Error::target_exited, context, "The process exited.",
                                          Impact::stage_stopped, false});
    const auto time =
        (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    return ProcessIdentity{pid, time, std::move(path),
                           machine == IMAGE_FILE_MACHINE_UNKNOWN ? native : machine};
}

Result<ProcessAccess> acquire(const ProcessIdentity &expected, Opener open) {
    const Context context{Stage::access, "process", std::to_string(expected.pid)};
    if (expected.machine != IMAGE_FILE_MACHINE_AMD64)
        return std::unexpected(Diagnostic{Error::unsupported_runtime, context,
                                          "An x64 target is required.", Impact::stage_stopped,
                                          false});
    ProcessAccess access{expected, OwnedHandle(open(query_rights, FALSE, expected.pid)),
                         std::nullopt};
    if (!access.handle)
        return std::unexpected(open_error(context, GetLastError()));
    if (auto status = verify_identity(access); !status)
        return std::unexpected(status.error());
    OwnedHandle reader(open(query_rights | PROCESS_VM_READ, FALSE, expected.pid));
    if (!reader) {
        auto error = open_error(context, GetLastError());
        if (error.id != Error::permission_denied)
            return std::unexpected(error);
        error.impact = Impact::reduced_coverage;
        error.message = "Memory access was denied. Only process metadata is available.";
        access.read_failure = std::move(error);
    } else {
        access.handle = std::move(reader);
    }
    if (auto status = verify_identity(access); !status)
        return std::unexpected(status.error());
    return access;
}
}

namespace agent_raper {
Result<ProcessAccess> open_process(const ProcessIdentity &expected) {
    return windows::acquire(expected, OpenProcess);
}
Result<void> verify_identity(const ProcessAccess &process) {
    const Context context{Stage::access, "process", std::to_string(process.identity.pid)};
    auto actual = windows::identify(process.handle.get(), context);
    if (!actual)
        return std::unexpected(actual.error());
    if (*actual != process.identity)
        return std::unexpected(Diagnostic{Error::identity_changed, context,
                                          "The process identity changed.", Impact::scan_stopped,
                                          false});
    return {};
}
}
