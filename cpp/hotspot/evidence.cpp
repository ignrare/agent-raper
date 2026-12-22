#include <agent_raper/evidence.hpp>
#include <cmath>
#include <set>
namespace agent_raper::hotspot::evidence {
namespace {
struct Builder {
    std::vector<Record> records;
    bool valid = true;
    std::set<std::pair<Source, Address>> locations;
    void add(Source source, decltype(Record::value) value,
             Availability availability = Availability::observed,
             Reproduction reproduction = Reproduction::once) {
        records.push_back({records.size(), source, Stage::inspection, availability, reproduction,
                           std::move(value)});
    }
    void failed(Source source, const Diagnostic &error) {
        if (error.message.empty() || error.context.subsystem.empty() ||
            error.id < Error::platform || error.id > Error::internal)
            valid = false;
        add(source, error, Availability::unavailable);
    }
    void origin(Source source, Provenance ref) {
        if (ref.source != source || !ref.address ||
            (ref.extraction != Extraction::direct && ref.extraction != Extraction::validated))
            valid = false;
        if (source != Source::callback && source != Source::jplis && source != Source::signature &&
            !locations.emplace(source, ref.address).second)
            valid = false;
    }
    template <class T> void list(Source source, const Result<std::vector<T>> &items) {
        if (!items)
            return failed(source, items.error());
        for (const auto &item : *items) {
            origin(source, item.origin);
            add(source, item, Availability::observed,
                source == Source::environment_list || source == Source::agent_list
                    ? Reproduction::consistent
                    : Reproduction::once);
        }
    }
    template <class T> void single(Source source, const Result<T> &item) {
        if (!item)
            return failed(source, item.error());
        origin(source, item->origin);
        add(source, *item);
    }
    void history(Source source, const Result<History> &log) {
        if (!log)
            return failed(source, log.error());
        if (log->events.size() > log->capacity)
            valid = false;
        double previous = 0;
        for (const auto &event : log->events) {
            origin(source, event.origin);
            if (!std::isfinite(event.uptime) || event.uptime < previous ||
                event.kind < EventKind::vm_operation || event.kind > EventKind::other)
                valid = false;
            previous = event.uptime;
            add(source, event, Availability::observed, Reproduction::consistent);
        }
    }
};
}
Result<Evidence> freeze(const Fixture &fixture) {
    const auto &out = fixture.observations;
    const auto &target = out.target;
    const auto &runtime = out.runtime;
    Builder b;
    if (fixture.parser_version != 1 || !target.pid || !target.creation_time ||
        target.executable.empty() || target.machine != IMAGE_FILE_MACHINE_AMD64 ||
        target.machine != runtime.machine || !runtime.image.base || !runtime.image.size ||
        runtime.vendor.empty() || runtime.version.empty() || runtime.family < Family::jdk8 ||
        runtime.family > Family::jdk21)
        b.valid = false;
    if (!fixture.stages.contains(Stage::inspection))
        b.valid = false;
    for (auto [stage, state] : fixture.stages)
        if (stage < Stage::discovery || stage > Stage::reporting || state < StageState::pending ||
            state > StageState::canceled)
            b.valid = false;
    for (const auto *list : {&out.arguments, &out.flags})
        if (*list)
            for (const auto &option : **list)
                if (option.kind < OptionKind::java_agent || option.kind > OptionKind::other)
                    b.valid = false;
    if (out.agents)
        for (const auto &agent : *out.agents)
            if (agent.file.empty() || agent.file.size() > 255)
                b.valid = false;
    if (out.attachment.listener && (out.attachment.listener->state < ListenerState::inactive ||
                                    out.attachment.listener->state > ListenerState::initialized))
        b.valid = false;
    b.list(Source::arguments, out.arguments);
    b.list(Source::flags, out.flags);
    b.list(Source::vm_export, out.exports);
    b.list(Source::environment_list, out.environments);
    b.list(Source::agent_list, out.agents);
    if (out.instrument_module) {
        b.origin(Source::module, *out.instrument_module);
        b.add(Source::module, *out.instrument_module);
        b.list(Source::jplis, out.instrumentation);
    } else {
        b.add(Source::module, std::monostate{}, Availability::absent);
        if (!out.instrumentation && out.instrumentation.error().id != Error::feature_unavailable)
            b.failed(Source::jplis, out.instrumentation.error());
        if (out.instrumentation && !out.instrumentation->empty())
            b.valid = false;
    }
    b.single(Source::listener, out.attachment.listener);
    b.single(Source::class_counter, out.changes.counter);
    b.history(Source::class_log, out.changes.history);
    b.history(Source::vm_log, out.vm_history);
    b.history(Source::dll_log, out.dll_history);
    std::map<Address, const Environment *> environments;
    if (out.environments)
        for (const auto &env : *out.environments)
            environments.emplace(env.origin.address, &env);
    std::set<Address> linked;
    std::set<std::pair<Address, bool>> roles;
    if (out.instrumentation)
        for (const auto &link : *out.instrumentation) {
            auto it = environments.find(link.environment);
            if (it == environments.end() || it->second->disposed ||
                link.origin.extraction != Extraction::validated ||
                link.origin.address > UINTPTR_MAX - 88 ||
                !roles.emplace(link.origin.address, link.retransformation).second ||
                !linked.insert(link.environment).second ||
                it->second->storage != link.origin.address + (link.retransformation ? 32u : 8u))
                b.valid = false;
        }
    std::set<std::pair<Address, size_t>> slots;
    for (const auto &item : out.native) {
        const auto source = item.environment ? Source::callback : Source::mapping;
        b.origin(source, item.origin);
        if (item.backing < Backing::private_executable || item.backing > Backing::unresolved ||
            (item.backing == Backing::verified_image) != item.module.has_value())
            b.valid = false;
        if (item.environment) {
            auto it = environments.find(*item.environment);
            if (it == environments.end() || !item.callback_index ||
                *item.callback_index >= it->second->callbacks.size() ||
                it->second->callbacks[*item.callback_index] != item.origin.address ||
                !slots.emplace(*item.environment, *item.callback_index).second)
                b.valid = false;
        } else if (item.callback_index || item.region != item.origin.address)
            b.valid = false;
        b.add(source, item);
    }
    for (const auto &hit : fixture.signatures) {
        b.origin(Source::signature, hit.origin);
        if (hit.id.empty() || !hit.revision || !hit.region || hit.region > hit.origin.address)
            b.valid = false;
        b.add(Source::signature, hit);
    }
    if (!b.valid)
        return std::unexpected(Diagnostic{Error::decode_invalid,
                                          {Stage::observation, "evidence", "snapshot"},
                                          "Invalid evidence fields or references.",
                                          Impact::stage_stopped,
                                          false});
    return std::make_shared<const Snapshot>(fixture, std::move(b.records));
}
}
