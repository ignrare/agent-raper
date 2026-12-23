#include <agent_raper/evidence.hpp>
#include <set>
#include <tuple>
namespace agent_raper::hotspot::evidence {
namespace {
std::optional<Address> unique_owner(const Observations &out) {
    if (!out.instrument_module || !out.agents || !out.instrumentation)
        return {};
    const Address module = out.instrument_module->address;
    size_t loaded = 0;
    for (const auto &agent : *out.agents)
        if (agent.loaded && agent.module == module &&
            agent.origin.extraction == Extraction::validated)
            ++loaded;
    if (loaded != 1)
        return {};
    std::set<Address> agents, environments;
    for (const auto &link : *out.instrumentation) {
        agents.insert(link.origin.address);
        environments.insert(link.environment);
    }
    if (agents.size() != 1)
        return {};
    for (const auto &item : out.native)
        if (item.environment && environments.contains(*item.environment) && item.module == module &&
            item.backing == Backing::verified_image &&
            item.origin.extraction == Extraction::validated)
            return *agents.begin();
    return {};
}
}
std::vector<Case> correlate(const Snapshot &snapshot) {
    const auto &out = snapshot.fixture.observations;
    const auto owner_id = unique_owner(out);
    std::map<Address, Address> owners;
    for (const auto &record : snapshot.records)
        if (auto link = std::get_if<Instrumentation>(&record.value))
            owners.emplace(link->environment, link->origin.address);
    std::vector<Case> cases;
    std::optional<size_t> layout_failure;
    std::map<std::pair<Attribution, Address>, size_t> entities;
    std::map<std::tuple<size_t, Source, Address>, size_t> dependencies;
    std::map<std::tuple<Address, std::string, unsigned, Encoding>, size_t> matches;
    for (const auto &record : snapshot.records) {
        if (record.availability == Availability::absent)
            continue;
        Attribution attribution = Attribution::unresolved;
        Address entity = 0;
        Address environment = 0;
        size_t index = cases.size();
        const auto error = std::get_if<Diagnostic>(&record.value);
        const bool shared_layout = error && error->context.scope == "private_layout";
        if (shared_layout) {
            if (!layout_failure)
                layout_failure = index;
            index = *layout_failure;
        }
        if (auto env = std::get_if<Environment>(&record.value))
            environment = env->origin.address;
        if (auto link = std::get_if<Instrumentation>(&record.value))
            environment = link->environment;
        if (auto native = std::get_if<NativeObservation>(&record.value))
            environment = native->environment.value_or(0);
        if (environment) {
            auto owner = owners.find(environment);
            attribution =
                owner == owners.end() ? Attribution::environment : Attribution::instrumentation;
            entity = owner == owners.end() ? environment : owner->second;
        }
        if (auto agent = std::get_if<Agent>(&record.value)) {
            attribution = Attribution::registry;
            entity = agent->origin.address;
            if (owner_id && agent->loaded && agent->module == out.instrument_module->address &&
                agent->origin.extraction == Extraction::validated) {
                attribution = Attribution::instrumentation;
                entity = *owner_id;
            }
        }
        if (owner_id && record.source == Source::module) {
            attribution = Attribution::instrumentation;
            entity = *owner_id;
        }
        if (entity)
            index = entities.try_emplace({attribution, entity}, index).first->second;
        if (auto hit = std::get_if<SignatureHit>(&record.value))
            index = matches
                        .try_emplace({hit->origin.address, hit->id, hit->revision, hit->encoding},
                                     index)
                        .first->second;
        if (index == cases.size())
            cases.push_back({attribution, {}, {}});
        auto &group = cases[index];
        group.support.push_back(record.id);
        auto source = record.source == Source::callback ? Source::environment_list : record.source;
        if (shared_layout)
            source = Source::environment_list;
        auto [it, inserted] = dependencies.try_emplace(
            {index, source, source == Source::environment_list ? environment : entity},
            group.dependencies.size());
        if (inserted)
            group.dependencies.emplace_back();
        group.dependencies[it->second].push_back(record.id);
    }
    return cases;
}
Finding categorize(const Snapshot &snapshot, const Case &group, const Basis &basis) {
    bool missing = false, observed = false, conflict = false;
    for (auto id : group.support) {
        if (id >= snapshot.records.size())
            return {Category::not_verified, Insufficient::coverage, true};
        const auto &record = snapshot.records[id];
        observed |= record.availability == Availability::observed;
        missing |= record.availability == Availability::unavailable;
        if (auto error = std::get_if<Diagnostic>(&record.value))
            conflict |= error->id == Error::source_conflict || error->id == Error::identity_changed;
    }
    if (conflict)
        return {Category::not_verified, Insufficient::contradiction, true};
    if (!observed)
        return {Category::not_verified, Insufficient::coverage, true};
    if (auto review = std::get_if<Review>(&basis); review && !review->reason.empty())
        return {Category::warning, {}, missing};
    if (auto change = std::get_if<Modification>(&basis); change && !change->verified_change.empty())
        return {Category::unattributed_modifications, Insufficient::identity, missing};
    if (missing)
        return {Category::not_verified, Insufficient::coverage, true};
    if (auto auth = std::get_if<Authorization>(&basis);
        auth && !auth->policy.empty() && !auth->verified_identity.empty())
        return {Category::legitimate, {}, false};
    if (auto reason = std::get_if<Insufficient>(&basis)) {
        if (*reason == Insufficient::coverage || *reason == Insufficient::contradiction)
            return {Category::not_verified, *reason, true};
        return {{}, *reason, false};
    }
    return {{}, Insufficient::proof, false};
}
}
