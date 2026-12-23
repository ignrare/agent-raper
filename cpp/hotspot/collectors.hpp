#pragma once
#include <agent_raper/observations.hpp>
#include <cstring>
#include <functional>
#include <span>

namespace agent_raper::hotspot {
struct HistoryLayout {
    std::uint32_t listener, counter, classes, operations, libraries;
    std::size_t header;
};
struct Layout {
    Family family;
    GUID jvm;
    GUID instrument;
    std::uint32_t environments;
    std::uint32_t agents;
    std::size_t callbacks;
    std::size_t capabilities;
    std::size_t hook;
    HistoryLayout history{};
};
struct Reader {
    std::function<Result<std::vector<std::byte>>(Address, std::size_t)> fetch;
    const Inventory &inventory;
    const Module &jvm;
    struct Usage {
        size_t reads{}, bytes{};
    };
    const Usage *usage{};
    template <class F>
    auto measure(Observations &out, const char *id, const char *capability, F collect) const {
        CollectorRun run{id, capability};
        const auto start = ScanControl::Clock::now();
        auto before = usage ? *usage : Usage{};
        auto value = collect();
        if (usage) {
            run.reads = usage->reads - before.reads;
            run.bytes_requested = usage->bytes - before.bytes;
        }
        run.elapsed =
            std::chrono::duration_cast<std::chrono::nanoseconds>(ScanControl::Clock::now() - start);
        if (!value) {
            const auto &error = value.error();
            run.status = Execution::failed;
            run.failed_stage = error.system_error ? "memory read" : "validation";
            run.reason = error.message;
            if (error.system_error)
                run.windows_error = error.system_error->value();
        } else if constexpr (requires { value->events.size(); })
            run.observations = value->events.size();
        else if constexpr (requires { value->size(); })
            run.observations = value->size();
        else
            run.observations = 1;
        out.collectors.push_back(std::move(run));
        return value;
    }
    template <typename T> Result<T> value(Address address) const {
        static_assert(std::is_trivially_copyable_v<T>);
        if (!address || address % alignof(T) || address > UINTPTR_MAX - sizeof(T))
            return std::unexpected(failure("Invalid metadata address."));
        auto data = fetch(address, sizeof(T));
        if (!data)
            return std::unexpected(data.error());
        if (data->size() != sizeof(T))
            return std::unexpected(failure("Truncated metadata."));
        T output{};
        std::memcpy(&output, data->data(), sizeof(T));
        return output;
    }
    Result<std::string> text(Address address) const;
    static Diagnostic failure(const char *message, Error id = Error::decode_invalid);
    bool executable(Address address) const;
};
template <typename T> T at(std::span<const std::byte> bytes, std::size_t offset) {
    T result{};
    if (offset <= bytes.size() && sizeof(T) <= bytes.size() - offset)
        std::memcpy(&result, bytes.data() + offset, sizeof(T));
    return result;
}
Result<History> history(const Reader &reader, const Layout &layout, Source source);
void runtime_evidence(const Reader &reader, const Layout *layout, Observations &out);
Result<std::vector<NativeObservation>>
native_evidence(const Inventory &inventory, const Result<std::vector<Environment>> &environments,
                const ScanControl &control);
bool contains(const Module &module, Address address, std::size_t length = 1);
Result<GUID> debug_identity(const Reader &reader, const Module &module);
const Layout *layout_for(Family family, const GUID &id);
Option option(std::string_view text, Provenance origin);
Result<std::vector<Option>> options(const Reader &reader, const Profile &profile, Source source);
Result<std::vector<ExportFlag>> export_flags(const Reader &reader, const Profile &profile);
Result<std::vector<Environment>> environments(const Reader &reader, const Layout &layout);
Result<std::vector<Agent>> agents(const Reader &reader, const Layout &layout);
Result<std::vector<Instrumentation>> instrumentation(const Reader &reader, const Module &module,
                                                     std::span<const Environment> records);
}
