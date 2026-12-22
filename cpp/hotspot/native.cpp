#include "collectors.hpp"
#include <algorithm>
#include <array>

namespace agent_raper::hotspot {
namespace {
bool same_path(const std::wstring &path, const std::wstring &mapped) {
    if (path.empty() || mapped.empty())
        return false;
    if (!_wcsicmp(path.c_str(), mapped.c_str()))
        return true;
    if (path.size() < 4 || path[1] != L':' || path[2] != L'\\')
        return false;
    std::array<wchar_t, 2048> device{};
    if (!QueryDosDeviceW(path.substr(0, 2).c_str(), device.data(),
                         static_cast<DWORD>(device.size())))
        return false;
    const auto full = std::wstring(device.data()) + path.substr(2);
    return !_wcsicmp(full.c_str(), mapped.c_str());
}
bool executable(const Region &region) {
    return !(region.protection & PAGE_GUARD) &&
           (region.protection &
            (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
}
}
Result<std::vector<NativeObservation>>
native_evidence(const Inventory &inventory, const Result<std::vector<Environment>> &environments,
                const ScanControl &control) {
    std::vector<NativeObservation> result;
    std::map<Address, const Module *> modules;
    const Context context{Stage::inspection, "native", "executable mappings"};
    for (const auto &module : inventory.modules) {
        if (!modules.emplace(module.base, &module).second)
            return std::unexpected(
                Reader::failure("Conflicting module bases.", Error::source_conflict));
    }
    std::map<Address, bool> verified_paths;
    Address previous = 0;
    for (const auto &region : inventory.regions) {
        if (auto status = control.checkpoint(context); !status)
            return std::unexpected(status.error());
        if (!region.size || region.base < previous || region.size > UINTPTR_MAX - region.base)
            return std::unexpected(
                Reader::failure("Inconsistent region inventory.", Error::source_conflict));
        previous = region.base + region.size;
        if (region.type == MEM_PRIVATE && executable(region))
            result.push_back({{Source::mapping, region.base, Extraction::direct},
                              Backing::private_executable,
                              region.base,
                              std::nullopt,
                              std::nullopt});
    }
    if (!environments)
        return result;
    for (const auto &env : *environments) {
        if (auto status = control.checkpoint(context); !status)
            return std::unexpected(status.error());
        if (env.disposed)
            continue;
        for (size_t index = 0; index < env.callbacks.size(); ++index) {
            const auto address = env.callbacks[index];
            if (!address)
                continue;
            NativeObservation observation{{Source::callback, address, Extraction::direct},
                                          Backing::unresolved,
                                          0,
                                          std::nullopt,
                                          env.origin.address,
                                          index};
            auto region = std::ranges::upper_bound(inventory.regions, address, {}, &Region::base);
            if (region != inventory.regions.begin()) {
                --region;
                if (address - region->base < region->size && executable(*region)) {
                    observation.region = region->base;
                    if (region->type == MEM_PRIVATE)
                        observation.backing = Backing::private_executable;
                    const auto found = modules.find(region->allocation_base);
                    if (region->type == MEM_IMAGE && found != modules.end() &&
                        region->mapped_file) {
                        const auto &module = *found->second;
                        if (module.path && contains(module, region->base, region->size)) {
                            auto [entry, inserted] =
                                verified_paths.try_emplace(region->base, false);
                            if (inserted)
                                entry->second = same_path(*module.path, *region->mapped_file);
                            if (entry->second) {
                                observation.module = module.base;
                                observation.backing = Backing::verified_image;
                                observation.origin.extraction = Extraction::validated;
                            }
                        }
                    }
                }
            }
            result.push_back(observation);
        }
    }
    return result;
}
}
