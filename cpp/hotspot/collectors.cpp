#include "collectors.hpp"
#include <algorithm>
#include <filesystem>

namespace agent_raper::hotspot {
namespace {
void inventory_limits(CollectorRun &run, const Inventory &inventory, std::string_view scope) {
    for (const auto &issue : inventory.limitations) {
        if (issue.context.scope != scope)
            continue;
        run.status = Execution::partial;
        if (!run.failed_stage.empty())
            run.failed_stage += " + ";
        run.failed_stage += scope;
        if (!run.reason.empty())
            run.reason += " ";
        run.reason += issue.message;
        if (issue.system_error)
            run.windows_error = issue.system_error->value();
    }
}
}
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
    Observations out{};
    out.target = profile.target;
    out.runtime = profile.runtime;
    const auto module_start = ScanControl::Clock::now();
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
    CollectorRun module{"module", "loaded module inventory"};
    module.observations = instrument ? 1u : 0u;
    module.elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(
        ScanControl::Clock::now() - module_start);
    inventory_limits(module, inventory, "modules");
    const bool module_gap = module.status == Execution::partial;
    out.collectors.push_back(std::move(module));
    std::size_t remaining = 2 * 1024 * 1024;
    Reader::Usage usage;
    Reader reader{
        [&](Address address, std::size_t length) -> Result<std::vector<std::byte>> {
            if (auto status = control.checkpoint({Stage::inspection, "HotSpot", "observations"});
                !status)
                return std::unexpected(status.error());
            if (length > remaining)
                return std::unexpected(Reader::failure("Metadata read budget exceeded.",
                                                       Error::memory_budget_exceeded));
            remaining -= length;
            ++usage.reads;
            usage.bytes += length;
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
        inventory, jvm, &usage};
    auto id = reader.measure(out, "private_layout", "matching JVM family and CodeView GUID",
                             [&] { return debug_identity(reader, jvm); });
    const auto layout = id ? layout_for(profile.runtime.family, *id) : nullptr;
    auto unsupported =
        std::unexpected(id ? Reader::failure("Private layout not verified for this JVM.",
                                             Error::feature_unavailable)
                           : id.error());
    out.private_layout = layout != nullptr;
    if (!layout) {
        auto &gate = out.collectors.back();
        gate.status = Execution::failed;
        gate.failed_stage = id ? "profile match" : "JVM build identity";
        gate.reason = id ? "No validated private layout matches the JVM family and CodeView GUID."
                         : id.error().message;
        gate.observations = 0;
        unsupported.error().context.scope = "private_layout";
        out.environments = unsupported;
        out.agents = unsupported;
        out.instrumentation = unsupported;
        out.attachment.listener = unsupported;
        out.changes.counter = unsupported;
        out.changes.history = unsupported;
        out.vm_history = unsupported;
        out.dll_history = unsupported;
        const auto dependency = gate;
        for (auto name : {"environment_list", "agent_list", "jplis", "listener", "class_counter",
                          "class_log", "vm_log", "dll_log"}) {
            CollectorRun skipped{name,
                                 "validated private layout",
                                 Execution::skipped,
                                 "private_layout",
                                 dependency.reason,
                                 dependency.windows_error};
            out.collectors.push_back(std::move(skipped));
        }
    }
    out.arguments = reader.measure(out, "arguments", "exported JVM arguments",
                                   [&] { return options(reader, profile, Source::arguments); });
    out.flags = reader.measure(out, "flags", "exported JVM flags",
                               [&] { return options(reader, profile, Source::flags); });
    out.exports = reader.measure(out, "vm_export", "JVMTI export fields",
                                 [&] { return export_flags(reader, profile); });
    if (instrument)
        out.instrument_module = Provenance{Source::module, instrument->base, Extraction::direct};
    if (layout) {
        out.environments = reader.measure(out, "environment_list", "JVMTI layout",
                                          [&] { return environments(reader, *layout); });
        out.agents = reader.measure(out, "agent_list", "agent registry layout",
                                    [&] { return agents(reader, *layout); });
        if (!out.environments) {
            out.instrumentation = std::unexpected(out.environments.error());
            CollectorRun skipped{"jplis", "valid JVMTI environments", Execution::skipped,
                                 "environment_list", out.environments.error().message};
            if (out.environments.error().system_error)
                skipped.windows_error = out.environments.error().system_error->value();
            out.collectors.push_back(std::move(skipped));
        } else if (!instrument) {
            out.instrumentation = std::unexpected(
                Reader::failure("Instrumentation module unavailable.", Error::feature_unavailable));
            if (module_gap)
                out.collectors.push_back({"jplis", "instrument.dll", Execution::skipped, "module",
                                          "Incomplete module inventory."});
            else
                out.collectors.push_back({"jplis",
                                          "instrument.dll",
                                          Execution::not_applicable,
                                          {},
                                          "Instrumentation module absent."});
        } else
            out.instrumentation = reader.measure(
                out, "jplis", "verified instrument.dll and JVMTI environments",
                [&]() -> Result<std::vector<Instrumentation>> {
                    const auto instrument_id = debug_identity(reader, *instrument);
                    if (!instrument_id)
                        return std::unexpected(instrument_id.error());
                    else if (IsEqualGUID(*instrument_id, layout->instrument))
                        return instrumentation(reader, *instrument, *out.environments);
                    else
                        return std::unexpected(Reader::failure(
                            "Instrumentation layout not verified.", Error::feature_unavailable));
                });
    }
    runtime_evidence(reader, layout, out);
    auto native = reader.measure(out, "native", "region inventory and JVMTI callbacks", [&] {
        return native_evidence(inventory, out.environments, control);
    });
    if (!native)
        return std::unexpected(native.error());
    out.native = std::move(*native);
    if (!out.environments) {
        auto &run = out.collectors.back();
        run.status = Execution::partial;
        run.failed_stage = "environment_list";
        run.reason = "Callback attribution skipped because JVMTI environments were unavailable.";
    }
    inventory_limits(out.collectors.back(), inventory, "regions");
    inventory_limits(out.collectors.back(), inventory, "modules");
    out.collectors.push_back({"signature", "approved signature rules and selected ranges",
                              Execution::skipped, "policy",
                              "No approved signature scan configured."});
    if (auto status = control.checkpoint({Stage::inspection, "HotSpot", "observations"}); !status)
        return std::unexpected(status.error());
    if (auto verified = verify_identity(process); !verified)
        return std::unexpected(verified.error());
    return out;
}
}
