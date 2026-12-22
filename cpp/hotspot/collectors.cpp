#include "collectors.hpp"
#include <algorithm>
#include <filesystem>

namespace agent_raper::hotspot {
Diagnostic Reader::failure(const char *message, Error id) {
    return {id,
            {Stage::inspection, "HotSpot", "runtime observations"},
            message,
            Impact::reduced_coverage,
            false};
}
Result<std::string> Reader::text(Address address) const {
    if (!address || address > UINTPTR_MAX - 4096)
        return std::unexpected(failure("Invalid text address."));
    std::string value;
    while (value.size() < 4096) {
        const auto start = address + value.size();
        const auto length = std::min({std::size_t{128}, 4096 - start % 4096, 4096 - value.size()});
        auto bytes = fetch(start, length);
        if (!bytes)
            return std::unexpected(bytes.error());
        if (bytes->size() != length)
            return std::unexpected(failure("Truncated text."));
        for (auto octet : *bytes) {
            if (octet == std::byte{})
                return value;
            const auto ch = std::to_integer<unsigned char>(octet);
            if (ch < 32 || ch == 127)
                return std::unexpected(failure("Invalid text character."));
            value.push_back(static_cast<char>(ch));
        }
    }
    return std::unexpected(failure("Unterminated text."));
}
bool Reader::executable(Address address) const {
    const auto &regions = inventory.regions;
    auto it = std::ranges::upper_bound(regions, address, {}, &Region::base);
    if (it == regions.begin())
        return false;
    const auto &region = *--it;
    return address - region.base < region.size && !(region.protection & PAGE_GUARD) &&
           (region.protection &
            (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
}

Result<Observations> collect(const ProcessAccess &process, const Inventory &inventory,
                             const Profile &profile, const ScanControl &control) {
    if (process.identity != inventory.target || profile.target != process.identity)
        return std::unexpected(
            Reader::failure("Metadata belongs to another process.", Error::identity_changed));
    if (auto verified = verify_identity(process); !verified)
        return std::unexpected(verified.error());
    const auto &jvm = profile.runtime.image;
    const Module *instrument = nullptr;
    bool found = false;
    for (const auto &module : inventory.modules) {
        if (module.base == jvm.base && module.size == jvm.size && module.path == jvm.path)
            found = true;
        if (module.path && _wcsicmp(std::filesystem::path(*module.path).filename().c_str(),
                                    L"instrument.dll") == 0) {
            if (instrument)
                return std::unexpected(
                    Reader::failure("Ambiguous instrumentation module.", Error::source_conflict));
            instrument = &module;
        }
    }
    if (!found)
        return std::unexpected(Reader::failure("JVM module changed.", Error::source_conflict));
    std::size_t remaining = 2 * 1024 * 1024;
    Reader reader{
        [&](Address address, std::size_t length) -> Result<std::vector<std::byte>> {
            if (auto status = control.checkpoint({Stage::inspection, "HotSpot", "observations"});
                !status)
                return std::unexpected(status.error());
            if (length > remaining)
                return std::unexpected(Reader::failure("Metadata read budget exceeded.",
                                                       Error::memory_budget_exceeded));
            remaining -= length;
            auto result = read_memory(process, address, length);
            if (result.status == ReadStatus::complete)
                return std::move(result.bytes);
            auto reason = Error::inaccessible_region;
            if (result.status == ReadStatus::changed)
                reason = Error::source_conflict;
            if (result.status == ReadStatus::partial)
                reason = Error::read_partial;
            if (result.status == ReadStatus::denied)
                reason = Error::permission_denied;
            auto error = Reader::failure("Metadata read incomplete.", reason);
            if (result.system_error)
                error.system_error =
                    std::error_code(static_cast<int>(result.system_error), std::system_category());
            return std::unexpected(error);
        },
        inventory, jvm};
    auto id = debug_identity(reader, jvm);
    const auto layout = id ? layout_for(profile.runtime.family, *id) : nullptr;
    auto unsupported =
        std::unexpected(id ? Reader::failure("Private layout not verified for this JVM.",
                                             Error::feature_unavailable)
                           : id.error());
    Observations out{options(reader, profile, Source::arguments),
                     options(reader, profile, Source::flags),
                     export_flags(reader, profile),
                     unsupported,
                     unsupported,
                     std::nullopt,
                     unsupported,
                     {{}, unsupported, {}},
                     {unsupported, unsupported, ChangeEvidence::history_unavailable},
                     unsupported,
                     unsupported,
                     {}};
    out.target = profile.target;
    out.runtime = profile.runtime;
    if (instrument)
        out.instrument_module = Provenance{Source::module, instrument->base, Extraction::direct};
    if (layout) {
        out.environments = environments(reader, *layout);
        out.agents = agents(reader, *layout);
        if (!out.environments)
            out.instrumentation = std::unexpected(out.environments.error());
        else if (!instrument)
            out.instrumentation = std::unexpected(
                Reader::failure("Instrumentation module unavailable.", Error::feature_unavailable));
        else {
            const auto instrument_id = debug_identity(reader, *instrument);
            if (!instrument_id)
                out.instrumentation = std::unexpected(instrument_id.error());
            else if (IsEqualGUID(*instrument_id, layout->instrument))
                out.instrumentation = instrumentation(reader, *instrument, *out.environments);
            else
                out.instrumentation = std::unexpected(Reader::failure(
                    "Instrumentation layout not verified.", Error::feature_unavailable));
        }
    }
    runtime_evidence(reader, layout, out);
    auto native = native_evidence(inventory, out.environments, control);
    if (!native)
        return std::unexpected(native.error());
    out.native = std::move(*native);
    if (auto status = control.checkpoint({Stage::inspection, "HotSpot", "observations"}); !status)
        return std::unexpected(status.error());
    if (auto verified = verify_identity(process); !verified)
        return std::unexpected(verified.error());
    return out;
}
}
