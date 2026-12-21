#include "memory_internal.hpp"
#include <algorithm>
#include <limits>

namespace agent_raper::windows {
namespace {
bool readable(DWORD protection) {
    if (protection & PAGE_GUARD)
        return false;
    switch (protection & 0xff) {
    case PAGE_READONLY:
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
    case PAGE_EXECUTE_READ:
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return true;
    default:
        return false;
    }
}

bool same_mapping(const MEMORY_BASIC_INFORMATION &a, const MEMORY_BASIC_INFORMATION &b) {
    return a.BaseAddress == b.BaseAddress && a.AllocationBase == b.AllocationBase &&
           a.RegionSize == b.RegionSize && a.State == b.State && a.Protect == b.Protect &&
           a.Type == b.Type;
}
}

ReadResult read_bounded(const ProcessAccess &process, Address address, std::size_t length,
                        MemoryApi api) {
    const auto failure = [length](ReadStatus status, DWORD error = 0, std::size_t copied = 0) {
        return ReadResult{status, length, copied, error, {}};
    };
    if (!address || !length || length > std::numeric_limits<Address>::max() - address)
        return failure(ReadStatus::invalid_request);
    if (length > max_read_size)
        return failure(ReadStatus::resource_limit);
    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    if (address < reinterpret_cast<Address>(system.lpMinimumApplicationAddress) ||
        address + length - 1 > reinterpret_cast<Address>(system.lpMaximumApplicationAddress))
        return failure(ReadStatus::invalid_request);
    if (process.read_failure)
        return failure(ReadStatus::denied, ERROR_ACCESS_DENIED);
    const HANDLE handle = process.handle.get();
    auto exited = [handle]() { return WaitForSingleObject(handle, 0) == WAIT_OBJECT_0; };
    if (exited())
        return failure(ReadStatus::exited);
    const auto pointer = reinterpret_cast<LPCVOID>(address);
    MEMORY_BASIC_INFORMATION before{};
    if (api.query(handle, pointer, &before, sizeof(before)) != sizeof(before)) {
        const auto error = GetLastError();
        if (exited())
            return failure(ReadStatus::exited, error);
        return failure(error == ERROR_ACCESS_DENIED ? ReadStatus::denied : ReadStatus::failed,
                       error);
    }
    if (before.State != MEM_COMMIT)
        return failure(ReadStatus::unmapped);
    if (!readable(before.Protect))
        return failure(ReadStatus::denied);
    const auto base = reinterpret_cast<Address>(before.BaseAddress);
    if (address < base || address - base >= before.RegionSize)
        return failure(ReadStatus::changed);
    const auto amount = std::min(length, before.RegionSize - (address - base));
    std::vector<std::byte> buffer(amount);
    SIZE_T copied = 0;
    const BOOL ok = api.read(handle, pointer, buffer.data(), amount, &copied);
    const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    if (exited())
        return failure(ReadStatus::exited, error, copied);
    if (copied > amount)
        return failure(ReadStatus::failed, ERROR_INVALID_DATA);
    MEMORY_BASIC_INFORMATION after{};
    if (api.query(handle, pointer, &after, sizeof(after)) != sizeof(after)) {
        const DWORD query_error = GetLastError();
        return failure(exited() ? ReadStatus::exited : ReadStatus::changed, query_error, copied);
    }
    if (exited())
        return failure(ReadStatus::exited, error, copied);
    if (!same_mapping(before, after))
        return failure(ReadStatus::changed, error, copied);
    if (!ok && error == ERROR_ACCESS_DENIED)
        return failure(ReadStatus::denied, error, copied);
    if (!ok && !copied && error != ERROR_PARTIAL_COPY)
        return failure(ReadStatus::failed, error);
    buffer.resize(copied);
    return {ok && copied == length ? ReadStatus::complete : ReadStatus::partial, length, copied,
            error, std::move(buffer)};
}
}

namespace agent_raper {
ReadResult read_memory(const ProcessAccess &process, Address address, std::size_t length) {
    return windows::read_bounded(process, address, length, {});
}
}
