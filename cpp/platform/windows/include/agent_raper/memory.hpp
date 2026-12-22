#pragma once
#include <agent_raper/process.hpp>
#include <cstddef>

namespace agent_raper {
using Address = std::uintptr_t;
inline constexpr std::size_t max_read_size = 64 * 1024;
enum class ReadStatus {
    complete,
    partial,
    denied,
    unmapped,
    changed,
    exited,
    invalid_request,
    resource_limit,
    failed
};
struct ReadResult {
    ReadStatus status;
    std::size_t requested;
    std::size_t copied;
    DWORD system_error;
    std::vector<std::byte> bytes;
};
struct Region {
    Address base;
    std::size_t size;
    DWORD protection;
    DWORD type;
    std::optional<std::wstring> mapped_file;
    Address allocation_base{};
};
struct Module {
    Address base;
    std::size_t size;
    std::optional<std::wstring> path;
};
struct Inventory {
    ProcessIdentity target{};
    std::vector<Region> regions;
    std::vector<Module> modules;
    std::vector<Diagnostic> limitations;
};
[[nodiscard]] ReadResult read_memory(const ProcessAccess &process, Address address,
                                     std::size_t length);
[[nodiscard]] Result<Inventory> enumerate_memory(const ProcessAccess &process,
                                                 const ScanControl &control = {});
}
