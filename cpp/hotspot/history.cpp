#include "collectors.hpp"
#include <algorithm>
#include <charconv>
#include <cmath>

namespace agent_raper::hotspot {
namespace {
constexpr std::size_t stride = 280;
constexpr std::size_t text_offset = 24;

template <typename T> Result<T> global(const Reader &reader, std::uint32_t slot) {
    if (!slot || reader.jvm.size > UINTPTR_MAX - reader.jvm.base || slot >= reader.jvm.size ||
        reader.jvm.size - slot < sizeof(T))
        return std::unexpected(
            Reader::failure("Runtime field unavailable.", Error::feature_unavailable));
    return reader.value<T>(reader.jvm.base + slot);
}

Result<Listener> listener(const Reader &reader, const Layout &layout) {
    const auto slot = layout.history.listener;
    auto state = layout.family == Family::jdk8 ? global<std::uint64_t>(reader, slot)
                                               : Result<std::uint64_t>(global<DWORD>(reader, slot));
    if (!state)
        return std::unexpected(state.error());
    if (*state > 2)
        return std::unexpected(Reader::failure("Invalid listener state."));
    return Listener{{Source::listener, reader.jvm.base + slot, Extraction::direct},
                    static_cast<ListenerState>(*state)};
}
Result<ClassCounter> counter(const Reader &reader, const Layout &layout) {
    const auto slot = layout.history.counter;
    const bool legacy = layout.family == Family::jdk8;
    auto count = legacy ? Result<std::uint64_t>(global<std::uint8_t>(reader, slot))
                        : global<std::uint64_t>(reader, slot);
    if (!count)
        return std::unexpected(count.error());
    if ((legacy && *count > 1) || *count > INT64_MAX)
        return std::unexpected(Reader::failure("Invalid class operation counter."));
    return ClassCounter{
        {Source::class_counter, reader.jvm.base + slot, Extraction::direct}, *count, legacy};
}

void classify_event(Event &event, std::string_view text) {
    constexpr std::string_view prefix = "redefined class name=";
    if (event.origin.source == Source::class_log && text.starts_with(prefix)) {
        text.remove_prefix(prefix.size());
        const auto pos = text.rfind(", count=");
        if (!pos || pos == text.npos)
            return;
        const auto digits = text.substr(pos + 8);
        unsigned count{};
        auto parsed = std::from_chars(digits.data(), digits.data() + digits.size(), count);
        if (parsed.ec != std::errc{} || parsed.ptr != digits.data() + digits.size())
            return;
        event.kind = EventKind::class_operation;
        event.subject = text.substr(0, pos);
        event.count = count;
    } else if (event.origin.source == Source::dll_log) {
        constexpr std::string_view unload = "Unloaded dll \"";
        constexpr std::string_view load = "Loaded shared library ";
        if (text.starts_with(unload)) {
            text.remove_prefix(unload.size());
            const auto quote = text.find("\" [");
            if (quote == text.npos || !text.ends_with("]"))
                return;
            text = text.substr(0, quote);
            event.kind = EventKind::library_unload;
        } else if (text.starts_with(load)) {
            text.remove_prefix(load.size());
            event.kind = EventKind::library_load;
        } else {
            if (text.starts_with("Attempting to load shared library ") ||
                text.starts_with("Attempt to unload dll "))
                event.kind = EventKind::library_attempt;
            return;
        }
        event.subject = text.substr(text.find_last_of("/\\") + 1);
        if (event.subject.empty())
            event.kind = EventKind::other;
    } else if (event.origin.source == Source::vm_log) {
        constexpr std::string_view marker = "VM operation: ";
        const auto start = text.find(marker);
        if (!text.starts_with("Executing ") || start == text.npos || start > 48)
            return;
        text.remove_prefix(start + marker.size());
        for (std::string_view name :
             {"RedefineClasses", "GetThreadListStackTraces", "ThreadDump", "HandshakeAllThreads",
              "G1CollectForAllocation", "GenCollectForAllocation", "SafepointCleanup", "Cleanup",
              "ClassLoaderStatsOperation", "GetAllStackTraces"}) {
            if (text == name || (text.starts_with(name) && text.substr(name.size()) == " done")) {
                event.kind = EventKind::vm_operation;
                event.subject = name;
                break;
            }
        }
    }
}
}

Result<History> history(const Reader &reader, const Layout &layout, Source source) {
    const auto &spec = layout.history;
    const auto slot = source == Source::class_log ? spec.classes
                      : source == Source::dll_log ? spec.libraries
                                                  : spec.operations;
    auto log = global<Address>(reader, slot);
    if (!log)
        return std::unexpected(log.error());
    if (!*log)
        return std::unexpected(
            Reader::failure("No event log available.", Error::feature_unavailable));
    if (*log % 8 || *log > UINTPTR_MAX - 168 || spec.header > 144)
        return std::unexpected(Reader::failure("Invalid event log address."));
    const auto address = *log + spec.header;
    auto before = reader.fetch(address, 24);
    if (!before)
        return std::unexpected(before.error());
    const auto capacity = at<DWORD>(*before, 0);
    const auto next = at<DWORD>(*before, 4);
    const auto count = at<DWORD>(*before, 8);
    const auto records = at<Address>(*before, 16);
    if (before->size() != 24 || !capacity || count > capacity || next >= capacity ||
        (count < capacity && next != count) || !records || records % 8 ||
        records > UINTPTR_MAX - stride * capacity)
        return std::unexpected(Reader::failure("Invalid circular event log."));
    if (capacity > 1024)
        return std::unexpected(Reader::failure("Event log exceeds the collector limit.",
                                               Error::memory_budget_exceeded));
    History result{{source, *log, Extraction::validated}, capacity, count == capacity, {}};
    for (std::size_t i = 0; i < count; ++i) {
        const auto pos = records + ((count == capacity ? next + i : i) % capacity) * stride;
        auto bytes = reader.fetch(pos, stride);
        if (!bytes)
            return std::unexpected(bytes.error());
        if (bytes->size() != stride)
            return std::unexpected(
                Reader::failure("Incomplete event record.", Error::read_partial));
        auto uptime = at<double>(*bytes, 0);
        if (!std::isfinite(uptime) || uptime < 0 || at<Address>(*bytes, 16) != pos + text_offset)
            return std::unexpected(Reader::failure("Unverified event record."));
        if (!result.events.empty() && uptime < result.events.back().uptime)
            return std::unexpected(
                Reader::failure("Event uptime regressed.", Error::source_conflict));
        const auto data = reinterpret_cast<const char *>(bytes->data() + text_offset);
        const auto end = std::find(data, data + 256, '\0');
        if (end == data + 256)
            return std::unexpected(Reader::failure("Unterminated event text."));
        Event event{
            {source, pos, Extraction::validated}, EventKind::other, uptime, {}, std::nullopt};
        classify_event(event, std::string_view(data, static_cast<std::size_t>(end - data)));
        auto repeat = reader.fetch(pos, stride);
        if (!repeat)
            return std::unexpected(repeat.error());
        if (*repeat != *bytes)
            return std::unexpected(
                Reader::failure("Event changed during inspection.", Error::source_conflict));
        result.events.push_back(std::move(event));
    }
    auto after = reader.fetch(address, 24);
    if (!after)
        return std::unexpected(after.error());
    auto current = global<Address>(reader, slot);
    if (!current)
        return std::unexpected(current.error());
    if (*after != *before || *current != *log)
        return std::unexpected(
            Reader::failure("Event log changed during inspection.", Error::source_conflict));
    return result;
}

void runtime_evidence(const Reader &reader, const Layout *layout, Observations &out) {
    for (const auto options : {&out.arguments, &out.flags}) {
        if (!*options)
            continue;
        for (const auto &item : **options) {
            for (const auto key :
                 {"-XX:+DisableAttachMechanism", "-XX:-DisableAttachMechanism",
                  "-XX:+StartAttachListener", "-XX:-StartAttachListener",
                  "-XX:+EnableDynamicAgentLoading", "-XX:-EnableDynamicAgentLoading",
                  "-Djdk.attach.allowAttachSelf"}) {
                if (item.key == key)
                    out.attachment.configuration.push_back(item);
            }
        }
    }
    if (!layout)
        return;
    out.attachment.listener = reader.measure(out, "listener", "private listener state",
                                             [&] { return listener(reader, *layout); });
    if (out.agents && layout->family == Family::jdk21) {
        auto &loads = out.attachment.dynamic_loads.emplace();
        for (const auto &agent : *out.agents)
            if (agent.loaded && agent.dynamic.value_or(false))
                loads.push_back(agent.origin);
    }
    out.changes.counter = reader.measure(out, "class_counter", "private class counter",
                                         [&] { return counter(reader, *layout); });
    out.changes.history = reader.measure(out, "class_log", "retained class log", [&] {
        return history(reader, *layout, Source::class_log);
    });
    if (out.changes.history)
        out.changes.evidence = ChangeEvidence::no_retained_event;
    if ((out.changes.counter && out.changes.counter->value) ||
        (out.changes.history &&
         std::ranges::any_of(out.changes.history->events, [](const Event &event) {
             return event.kind == EventKind::class_operation;
         })))
        out.changes.evidence = ChangeEvidence::operation_observed;
    out.vm_history = reader.measure(out, "vm_log", "retained VM log",
                                    [&] { return history(reader, *layout, Source::vm_log); });
    if (out.changes.evidence != ChangeEvidence::operation_observed && out.vm_history &&
        std::ranges::any_of(out.vm_history->events, [](const Event &event) {
            return event.kind == EventKind::vm_operation && event.subject == "RedefineClasses";
        }))
        out.changes.evidence = ChangeEvidence::operation_requested;
    out.dll_history = reader.measure(out, "dll_log", "retained native library log",
                                     [&] { return history(reader, *layout, Source::dll_log); });
}
}
