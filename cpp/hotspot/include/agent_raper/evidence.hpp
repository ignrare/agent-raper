#pragma once
#include <agent_raper/signatures.hpp>
#include <variant>
namespace agent_raper::hotspot::evidence {
enum class Availability { observed, unavailable, absent };
enum class Reproduction { once, consistent, control_fixture };
enum class Attribution { unresolved, environment, instrumentation, registry };
struct Record {
    size_t id;
    Source source;
    Stage stage;
    Availability availability;
    Reproduction reproduction;
    std::variant<Option, ExportFlag, Environment, Agent, Provenance, Instrumentation, Listener,
                 ClassCounter, Event, NativeObservation, SignatureHit, Diagnostic, std::monostate>
        value;
};
struct Fixture {
    Observations observations;
    std::vector<SignatureHit> signatures;
    std::map<Stage, StageState> stages;
    unsigned parser_version = 1;
};
struct Snapshot {
    const Fixture fixture;
    const std::vector<Record> records;
};
using Evidence = std::shared_ptr<const Snapshot>;
[[nodiscard]] Result<Evidence> freeze(const Fixture &fixture);
struct Case {
    Attribution attribution;
    std::vector<size_t> support;
    std::vector<std::vector<size_t>> dependencies;
};
[[nodiscard]] std::vector<Case> correlate(const Snapshot &snapshot);
enum class Category { legitimate, warning, confirmed, not_verified, unattributed_modifications };
enum class Insufficient { identity, coverage, contradiction, proof };
struct Authorization {
    std::string policy, verified_identity;
};
struct Review {
    std::string reason;
};
struct ValidatedProof {
    std::string rule, target;
    bool production, discriminative, lookalikes_checked, provenance_verified;
};
struct Modification {
    std::string verified_change;
};
using Basis = std::variant<Insufficient, Authorization, Review, ValidatedProof, Modification>;
struct Finding {
    std::optional<Category> primary;
    std::optional<Insufficient> insufficient;
    bool partial_coverage;
};
[[nodiscard]] Finding categorize(const Snapshot &snapshot, const Case &group,
                                 const Basis &basis = Insufficient::identity);
}
