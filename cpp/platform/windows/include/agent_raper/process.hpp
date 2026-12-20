#pragma once
#include <agent_raper/result.hpp>
#include <memory>
#include <vector>
#include <windows.h>

namespace agent_raper {
struct CloseHandleOnce {
    void operator()(HANDLE h) const noexcept {
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }
};
using OwnedHandle = std::unique_ptr<void, CloseHandleOnce>;
struct ProcessIdentity {
    DWORD pid;
    std::uint64_t creation_time;
    std::wstring executable;
    USHORT machine;
    bool operator==(const ProcessIdentity &) const = default;
};
struct Discovery {
    std::vector<ProcessIdentity> candidates;
    std::vector<Diagnostic> unavailable;
};
struct ProcessAccess {
    ProcessIdentity identity;
    OwnedHandle handle;
    std::optional<Diagnostic> read_failure;
};
[[nodiscard]] Result<Discovery> discover_java(const ScanControl &control = {});
[[nodiscard]] Result<ProcessAccess> open_process(const ProcessIdentity &expected);
[[nodiscard]] Result<void> verify_identity(const ProcessAccess &process);
}
