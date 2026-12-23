#pragma once
#include <agent_raper/assessment.hpp>
namespace agent_raper::hotspot::evidence::rules {
enum class State { experimental, validated, production, disabled };
struct Proof {
    std::string identity, version;
    size_t artifact, corroboration;
};
struct Rule {
    std::string_view id;
    unsigned revision;
    State state;
    std::string_view owner, intent, policy;
    std::wstring_view vendor, build;
    Attribution attribution;
    Source required, independent;
    std::string_view minimum, lookalikes, uncertainty, correlations, corpus, positive, negative;
    std::optional<Proof> (*verify)(const Snapshot &, const Case &);
    bool (*excluded)(const Snapshot &, const Case &);
    Category outcome = Category::confirmed;
};
struct Approval {
    std::string_view id;
    unsigned revision;
    std::string_view policy, corpus, positive, negative;
    bool operator==(const Approval &) const = default;
};
[[nodiscard]] Assessment evaluate(const Snapshot &, std::span<const Rule>,
                                  std::span<const Approval>);
}
