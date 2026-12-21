#pragma once
#include <agent_raper/memory.hpp>
#include <functional>
namespace agent_raper::windows {
struct MemoryApi {
    std::function<SIZE_T(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T)> query =
        VirtualQueryEx;
    std::function<BOOL(HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T *)> read = ReadProcessMemory;
};
ReadResult read_bounded(const ProcessAccess &process, Address address, std::size_t length,
                        MemoryApi api);
Result<Inventory> inventory(const ProcessAccess &process, const ScanControl &control,
                            MemoryApi api);
}
