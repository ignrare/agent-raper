#include "memory_internal.hpp"
#include <array>
#include <limits>
#include <psapi.h>

namespace agent_raper::windows {
namespace {
constexpr std::size_t region_limit = 65536;
constexpr std::size_t query_limit = region_limit * 2;
constexpr std::size_t module_limit = 4096;
constexpr std::size_t path_limit = 2048;
constexpr std::size_t path_budget = 4 * 1024 * 1024;

Diagnostic issue(Error id, const Context &context, const char *message) {
    return {id, context, message, Impact::reduced_coverage, true};
}

template <typename Lookup>
std::optional<std::wstring> lookup_path(std::size_t &remaining, Lookup lookup) {
    if (!remaining)
        return std::nullopt;
    std::array<wchar_t, path_limit> path{};
    const DWORD count = lookup(path.data(), static_cast<DWORD>(path.size()));
    if (!count || count >= path.size() || count > remaining)
        return std::nullopt;
    remaining -= count;
    return std::wstring(path.data(), count);
}

Result<void> collect_regions(HANDLE handle, Inventory &out, const ScanControl &control,
                             MemoryApi api, std::size_t &remaining) {
    const Context context{Stage::acquisition, "memory", "regions"};
    SYSTEM_INFO system{};
    GetNativeSystemInfo(&system);
    auto cursor = reinterpret_cast<Address>(system.lpMinimumApplicationAddress);
    const auto maximum = reinterpret_cast<Address>(system.lpMaximumApplicationAddress);
    for (std::size_t index = 0; cursor <= maximum; ++index) {
        if (WaitForSingleObject(handle, 0) == WAIT_OBJECT_0)
            return std::unexpected(Diagnostic{Error::target_exited, context, "The process exited.",
                                              Impact::scan_stopped, false});
        if (auto status = control.checkpoint(context); !status)
            return status;
        if (index >= query_limit || out.regions.size() >= region_limit) {
            out.limitations.push_back(
                issue(Error::memory_budget_exceeded, context, "Memory map limit reached."));
            break;
        }
        MEMORY_BASIC_INFORMATION info{};
        if (api.query(handle, reinterpret_cast<LPCVOID>(cursor), &info, sizeof(info)) !=
            sizeof(info)) {
            auto error = windows_error(context, static_cast<int>(GetLastError()));
            error.impact = Impact::reduced_coverage;
            out.limitations.push_back(std::move(error));
            break;
        }
        const auto base = reinterpret_cast<Address>(info.BaseAddress);
        if (base != cursor || !info.RegionSize ||
            info.RegionSize > std::numeric_limits<Address>::max() - base) {
            out.limitations.push_back(issue(Error::source_conflict, context,
                                            "Memory boundaries changed during enumeration."));
            break;
        }
        cursor = base + info.RegionSize;
        if (info.State != MEM_COMMIT)
            continue;
        Region region{base,      info.RegionSize, info.Protect,
                      info.Type, std::nullopt,    reinterpret_cast<Address>(info.AllocationBase)};
        if (info.Type == MEM_IMAGE || info.Type == MEM_MAPPED) {
            region.mapped_file = lookup_path(remaining, [&](wchar_t *path, DWORD size) {
                return GetMappedFileNameW(handle, info.BaseAddress, path, size);
            });
        }
        out.regions.push_back(std::move(region));
    }
    return {};
}

Result<void> collect_modules(HANDLE handle, Inventory &out, const ScanControl &control,
                             std::size_t &remaining) {
    const Context context{Stage::acquisition, "memory", "modules"};
    std::vector<HMODULE> modules(module_limit);
    const auto capacity = static_cast<DWORD>(modules.size() * sizeof(HMODULE));
    DWORD needed{};
    if (!EnumProcessModulesEx(handle, modules.data(), capacity, &needed, LIST_MODULES_64BIT)) {
        auto error = windows_error(context, static_cast<int>(GetLastError()));
        error.impact = Impact::reduced_coverage;
        out.limitations.push_back(std::move(error));
        return {};
    }
    if (needed > capacity || needed % sizeof(HMODULE) != 0 || !needed) {
        out.limitations.push_back(
            issue(needed > capacity ? Error::memory_budget_exceeded : Error::source_conflict,
                  context, "Module list was incomplete."));
        return {};
    }
    modules.resize(needed / sizeof(HMODULE));
    bool missing = false;
    for (const auto module : modules) {
        if (auto status = control.checkpoint(context); !status)
            return status;
        MODULEINFO info{};
        if (!module || !GetModuleInformation(handle, module, &info, sizeof(info)) ||
            info.lpBaseOfDll != module || !info.SizeOfImage ||
            info.SizeOfImage >
                std::numeric_limits<Address>::max() - reinterpret_cast<Address>(module)) {
            missing = true;
            continue;
        }
        auto path = lookup_path(remaining, [&](wchar_t *buffer, DWORD size) {
            return GetModuleFileNameExW(handle, module, buffer, size);
        });
        out.modules.push_back(
            {reinterpret_cast<Address>(module), info.SizeOfImage, std::move(path)});
    }
    if (missing)
        out.limitations.push_back(
            issue(Error::source_conflict, context, "Some module metadata was unavailable."));
    return {};
}
}

Result<Inventory> inventory(const ProcessAccess &process, const ScanControl &control,
                            MemoryApi api) {
    if (auto status = verify_identity(process); !status)
        return std::unexpected(status.error());
    if (process.read_failure)
        return std::unexpected(*process.read_failure);
    Inventory out;
    out.target = process.identity;
    auto remaining = path_budget;
    if (auto status = collect_regions(process.handle.get(), out, control, api, remaining); !status)
        return std::unexpected(status.error());
    if (auto status = verify_identity(process); !status)
        return std::unexpected(status.error());
    if (auto status = collect_modules(process.handle.get(), out, control, remaining); !status)
        return std::unexpected(status.error());
    if (auto status = verify_identity(process); !status)
        return std::unexpected(status.error());
    return out;
}
}

namespace agent_raper {
Result<Inventory> enumerate_memory(const ProcessAccess &process, const ScanControl &control) {
    return windows::inventory(process, control, {});
}
}
