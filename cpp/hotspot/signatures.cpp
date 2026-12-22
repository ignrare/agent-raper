#include "collectors.hpp"
#include <agent_raper/signatures.hpp>
#include <algorithm>
#include <set>

namespace agent_raper::hotspot {
namespace {
bool current_mapping(const ProcessAccess &process, const Region &region) {
    MEMORY_BASIC_INFORMATION live{};
    if (VirtualQueryEx(process.handle.get(), reinterpret_cast<LPCVOID>(region.base), &live,
                       sizeof(live)) != sizeof(live))
        return false;
    return live.State == MEM_COMMIT && live.Type == region.type &&
           live.Protect == region.protection &&
           reinterpret_cast<Address>(live.AllocationBase) == region.allocation_base &&
           live.RegionSize == region.size &&
           reinterpret_cast<Address>(live.BaseAddress) == region.base;
}
bool valid(const Signature &rule) {
    if (rule.id.empty() || rule.id.size() > 64 || !rule.revision || rule.pattern.size() < 4 ||
        rule.pattern.size() > 256 ||
        (rule.region_type != MEM_PRIVATE && rule.region_type != MEM_MAPPED &&
         rule.region_type != MEM_IMAGE))
        return false;
    if (rule.encoding == Encoding::binary)
        return true;
    if (rule.encoding != Encoding::ascii && rule.encoding != Encoding::utf16le)
        return false;
    const std::size_t width = rule.encoding == Encoding::ascii ? 1 : 2;
    if (rule.pattern.size() % width || rule.pattern.size() < 4 * width)
        return false;
    for (std::size_t i = 0; i < rule.pattern.size(); i += width) {
        if (rule.pattern[i] < std::byte{32} || rule.pattern[i] > std::byte{126} ||
            (width == 2 && rule.pattern[i + 1] != std::byte{}))
            return false;
    }
    return true;
}
bool whole(std::span<const std::byte> data, std::size_t start, Address address,
           const Signature &rule) {
    if (rule.encoding == Encoding::binary)
        return true;
    const std::size_t width = rule.encoding == Encoding::utf16le ? 2 : 1;
    const auto end = start + rule.pattern.size();
    if ((address + start) % width || start < width || data.size() - end < width)
        return false;
    for (std::size_t i = 0; i < width; ++i)
        if (data[start - width + i] != std::byte{} || data[end + i] != std::byte{})
            return false;
    return true;
}
}

Result<std::vector<SignatureHit>> match_signatures(const ProcessAccess &process,
                                                   const Inventory &inventory,
                                                   std::span<const Range> selected,
                                                   std::span<const Signature> rules,
                                                   SignatureBudget budget, ScanControl control) {
    std::vector<SignatureHit> hits;
    if (rules.empty() || selected.empty())
        return hits;
    if (inventory.target != process.identity)
        return std::unexpected(
            Reader::failure("Signature inventory mismatch.", Error::identity_changed));
    if (rules.size() > 32 || selected.size() > 128 || budget.bytes > 4 * 1024 * 1024 ||
        budget.hits > 1024 || !budget.hits || budget.duration.count() <= 0 ||
        budget.duration > std::chrono::seconds(5))
        return std::unexpected(
            Reader::failure("Invalid signature budget.", Error::memory_budget_exceeded));
    control.deadline = std::min(control.deadline, ScanControl::Clock::now() + budget.duration);
    const Context context{Stage::inspection, "signatures", "selected ranges"};
    std::set<std::string> ids;
    for (const auto &rule : rules)
        if (!valid(rule) || !ids.insert(rule.id).second)
            return std::unexpected(Reader::failure("Invalid or duplicate signature."));
    Address previous = 0;
    for (const auto range : selected) {
        if (auto status = control.checkpoint(context); !status)
            return std::unexpected(status.error());
        if (!range.length || range.address < previous || range.length > UINTPTR_MAX - range.address)
            return std::unexpected(Reader::failure("Invalid or overlapping signature scope."));
        previous = range.address + range.length;
        auto region = std::ranges::upper_bound(inventory.regions, range.address, {}, &Region::base);
        if (region == inventory.regions.begin())
            return std::unexpected(
                Reader::failure("Unmapped signature scope.", Error::inaccessible_region));
        --region;
        if (range.length > region->size ||
            range.address - region->base > region->size - range.length ||
            (region->protection & (PAGE_GUARD | PAGE_NOACCESS)))
            return std::unexpected(Reader::failure(
                "Signature scope crosses an inaccessible boundary.", Error::inaccessible_region));
        if (std::ranges::none_of(
                rules, [&](const auto &rule) { return rule.region_type == region->type; }))
            continue;
        if (!current_mapping(process, *region))
            return std::unexpected(
                Reader::failure("Signature mapping changed.", Error::source_conflict));
        auto plan = Snapshot::plan(process, std::span(&range, 1), budget.bytes);
        if (!plan)
            return std::unexpected(plan.error());
        budget.bytes -= range.length;
        std::vector<std::byte> bytes;
        bytes.reserve(range.length);
        while (bytes.size() < range.length) {
            auto chunk = plan->next(process, control);
            if (!chunk)
                return std::unexpected(chunk.error());
            if (!*chunk)
                return std::unexpected(
                    Reader::failure("Incomplete signature range.", Error::read_partial));
            const auto &part = chunk->value().bytes;
            bytes.insert(bytes.end(), part.begin(), part.end());
        }
        if (!current_mapping(process, *region))
            return std::unexpected(
                Reader::failure("Signature mapping changed.", Error::source_conflict));
        for (const auto &rule : rules) {
            if (rule.region_type != region->type || rule.pattern.size() > bytes.size())
                continue;
            for (std::size_t i = 0; i <= bytes.size() - rule.pattern.size(); ++i) {
                if (i % 4096 == 0) {
                    if (auto status = control.checkpoint(context); !status)
                        return std::unexpected(status.error());
                }
                if (bytes[i] != rule.pattern.front() ||
                    std::memcmp(bytes.data() + i, rule.pattern.data(), rule.pattern.size()) ||
                    !whole(bytes, i, range.address, rule))
                    continue;
                if (hits.size() >= budget.hits)
                    return std::unexpected(Reader::failure("Signature result limit reached.",
                                                           Error::memory_budget_exceeded));
                hits.push_back({{Source::signature, range.address + i, Extraction::direct},
                                rule.id,
                                rule.revision,
                                rule.encoding,
                                region->base,
                                region->type});
            }
        }
    }
    if (auto status = verify_identity(process); !status)
        return std::unexpected(status.error());
    return hits;
}
}
