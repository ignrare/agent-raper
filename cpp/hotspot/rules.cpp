#include "rules.hpp"
#include <algorithm>
#include <set>
namespace agent_raper::hotspot::evidence {
namespace rules {
namespace {
bool eligible(const Rule &r, const Runtime &runtime, const Case &group) {
    if (r.state != State::production || !r.revision || !r.verify || !r.excluded ||
        r.attribution == Attribution::unresolved || r.attribution != group.attribution ||
        r.vendor != runtime.vendor || r.build != runtime.version || r.required == r.independent ||
        r.positive == r.negative)
        return false;
    for (auto field : {r.id, r.owner, r.intent, r.policy, r.minimum, r.lookalikes, r.uncertainty,
                       r.correlations, r.corpus, r.positive, r.negative})
        if (field.empty())
            return false;
    return true;
}
bool independent(const Snapshot &snapshot, const Case &group, const Rule &rule,
                 const Proof &proof) {
    if (proof.identity.empty() || proof.version.empty())
        return false;
    auto witness = [&](size_t id, Source source) -> std::optional<size_t> {
        if (id >= snapshot.records.size())
            return {};
        const auto &record = snapshot.records[id];
        if (record.source != source || record.availability != Availability::observed)
            return {};
        for (size_t i = 0; i < group.dependencies.size(); ++i)
            if (std::ranges::find(group.dependencies[i], id) != group.dependencies[i].end())
                return i;
        return {};
    };
    auto a = witness(proof.artifact, rule.required);
    auto b = witness(proof.corroboration, rule.independent);
    return a && b && a != b;
}
}
Assessment evaluate(const Snapshot &snapshot, std::span<const Rule> catalog,
                    std::span<const Approval> approvals) {
    Assessment result;
    const auto &observations = snapshot.fixture.observations;
    result.incomplete = observations.collectors.empty();
    for (const auto &run : observations.collectors)
        if (run.status != Execution::completed && run.status != Execution::not_applicable)
            result.incomplete = true;
    std::vector<const Rule *> active;
    for (const auto &rule : catalog) {
        Approval required{rule.id,     rule.revision, rule.policy,
                          rule.corpus, rule.positive, rule.negative};
        if (std::ranges::find(approvals, required) != approvals.end())
            active.push_back(&rule);
    }
    for (const auto &stage : snapshot.fixture.stages) {
        if (stage.second != StageState::completed)
            result.incomplete = true;
    }
    std::set<std::string> identities;
    for (auto &group : correlate(snapshot)) {
        auto finding = categorize(snapshot, group);
        result.incomplete |= finding.partial_coverage;
        Decision decision{std::move(group), finding, {}, 0};
        if (!finding.partial_coverage)
            for (const auto *entry : active) {
                const auto &rule = *entry;
                if (!eligible(rule, snapshot.fixture.observations.runtime, decision.group) ||
                    rule.excluded(snapshot, decision.group))
                    continue;
                auto proof = rule.verify(snapshot, decision.group);
                if (!proof || !independent(snapshot, decision.group, rule, *proof))
                    continue;
                if (rule.outcome == Category::warning) {
                    decision.finding = {Category::warning, {}, false};
                    decision.rule = rule.id;
                    decision.revision = rule.revision;
                    continue;
                }
                if (rule.outcome != Category::confirmed)
                    continue;
                if (!identities.insert(proof->identity).second)
                    break;
                decision.finding = {Category::confirmed, {}, false};
                decision.rule = rule.id;
                decision.revision = rule.revision;
                break;
            }
        result.decisions.push_back(std::move(decision));
    }
    result.confirmed = identities.size();
    return result;
}
}
Assessment assess(const Snapshot &snapshot) {
    static constexpr std::array<rules::Rule, 0> catalog{};
    static constexpr std::array<rules::Approval, 0> approvals{};
    return rules::evaluate(snapshot, catalog, approvals);
}
}
