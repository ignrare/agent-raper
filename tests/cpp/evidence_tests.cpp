#include "collectors.hpp"
#include "rules.hpp"
#include <agent_raper/evidence.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <source_location>
using namespace agent_raper;
using namespace agent_raper::hotspot;
void check(bool value, std::source_location location = std::source_location::current()) {
    if (!value) {
        std::cerr << "Failed line " << location.line() << '\n';
        std::exit(EXIT_FAILURE);
    }
}
void benchmark() {
    Profile profile{};
    profile.runtime.image = {0x10000, 4096, {}};
    profile.fields[{"Arguments", "_num_jvm_args"}] = {"int", true, 0x10000, 0};
    profile.fields[{"Arguments", "_jvm_args_array"}] = {"char**", true, 0x10008, 0};
    Inventory inventory{};
    unsigned calls = 0;
    size_t bytes = 0;
    bool fail = false;
    Reader reader{[&](Address address, size_t length) -> Result<std::vector<std::byte>> {
                      ++calls;
                      bytes += length;
                      std::vector<std::byte> data(length);
                      if (address == 0x10000)
                          data[0] = std::byte{64};
                      else if (address == 0x10008) {
                          if (fail && calls > 2)
                              return std::unexpected(
                                  Reader::failure("Denied", Error::permission_denied));
                          Address base = 0x20000;
                          std::memcpy(data.data(), &base, sizeof(base));
                      } else if (address < 0x30000) {
                          for (size_t i = 0; i < length; i += 8) {
                              Address pointer = 0x30000 + (address + i - 0x20000) * 16;
                              std::memcpy(data.data() + i, &pointer, 8);
                          }
                      } else {
                          auto key = "-Dkey" + std::to_string((address - 0x30000) / 128);
                          std::memcpy(data.data(), key.data(), key.size());
                      }
                      return data;
                  },
                  inventory, profile.runtime.image};
    auto result = options(reader, profile, Source::arguments);
    check(result && result->size() == 64);
    for (size_t i = 0; i < 64; ++i)
        check((*result)[i].origin.address == 0x20000 + i * 8 &&
              (*result)[i].key == "-Dkey" + std::to_string(i));
    std::cout << calls << " reads " << bytes << " bytes\n";
    check(calls == 69 && bytes == 8728);
    calls = 0;
    fail = true;
    auto denied = options(reader, profile, Source::arguments);
    check(!denied && denied.error().id == Error::permission_denied);
}
using namespace agent_raper::hotspot::evidence;
Fixture sample() {
    Fixture fixture{};
    fixture.stages = {{Stage::inspection, StageState::partial},
                      {Stage::observation, StageState::completed}};
    auto &out = fixture.observations;
    out.target = {12, 123, L"java.exe", IMAGE_FILE_MACHINE_AMD64};
    out.runtime = {
        {0x10000, 4096, L"jvm.dll"}, L"fixture", L"17", Family::jdk17, IMAGE_FILE_MACHINE_AMD64};
    out.instrument_module = {Source::module, 0x20000, Extraction::direct};
    out.attachment.listener = std::unexpected(Reader::failure("Unreadable", Error::read_partial));
    out.changes.counter =
        ClassCounter{{Source::class_counter, 0x10008, Extraction::direct}, 0, false};
    for (Address i = 0; i < 3; ++i) {
        Address env = 0x30000 + i * 256;
        Address agent = i == 2 ? 0x50000 : 0x40000;
        Environment item{};
        item.origin = {Source::environment_list, env, Extraction::validated};
        item.storage = agent + (i == 1 ? 32 : 8);
        item.callbacks = {0x20010, 0x20010};
        out.environments->push_back(item);
        out.instrumentation->push_back(
            {{Source::jplis, agent, Extraction::validated}, env, i == 1, false});
        for (size_t slot = 0; slot < 2; ++slot)
            out.native.push_back({{Source::callback, 0x20010, Extraction::validated},
                                  Backing::verified_image,
                                  0x20000,
                                  0x20000,
                                  env,
                                  slot});
    }
    return fixture;
}
void contracts() {
    auto fixture = sample();
    auto frozen = freeze(fixture);
    check(frozen.has_value());
    const auto &snapshot = **frozen;
    auto roundtrip = freeze(snapshot.fixture);
    check(roundtrip && (*roundtrip)->records.size() == snapshot.records.size() &&
          (*roundtrip)->fixture.stages == fixture.stages);
    fixture.observations.target.pid = 0;
    check(!freeze(fixture) && snapshot.fixture.observations.target.pid == 12);
    fixture = sample();
    fixture.observations.instrumentation->front().environment = 1;
    check(!freeze(fixture));
    fixture = sample();
    fixture.observations.native.back().callback_index = 0;
    check(!freeze(fixture));
    fixture = sample();
    fixture.parser_version = 0;
    check(!freeze(fixture));
    auto cases = correlate(snapshot);
    check(cases.size() == 5);
    auto group = cases.front();
    check(group.attribution == Attribution::instrumentation && group.support.size() == 8 &&
          group.dependencies.size() == 3);
    check(cases[1].support.size() == 4);
    check(!categorize(snapshot, group).primary);
    check(categorize(snapshot, group, Authorization{"fixture", "known"}).primary ==
          Category::legitimate);
    check(categorize(snapshot, group, Review{"unexpected"}).primary == Category::warning);
    check(categorize(snapshot, group, Modification{"fixture change"}).primary ==
          Category::unattributed_modifications);
    check(categorize(snapshot, cases[3]).primary == Category::not_verified);
    group.support.push_back(cases[3].support.front());
    auto mixed = categorize(snapshot, group, Review{"unexpected"});
    check(mixed.primary == Category::warning && mixed.partial_coverage);
    check(categorize(snapshot, group, Authorization{"policy", "id"}).primary ==
          Category::not_verified);
    fixture = sample();
    fixture.observations.attachment.listener =
        std::unexpected(Reader::failure("Changed", Error::source_conflict));
    auto conflict = freeze(fixture);
    check(conflict && categorize(**conflict, group).insufficient == Insufficient::contradiction);
}
void ownership() {
    auto fixture = sample();
    auto &out = fixture.observations;
    out.environments->pop_back();
    out.instrumentation->pop_back();
    out.native.resize(4);
    out.agents->push_back({{Source::agent_list, 0x60000, Extraction::validated},
                           "instrument",
                           true,
                           true,
                           {},
                           0x20000});
    auto one = freeze(fixture);
    check(one.has_value());
    auto grouped = correlate(**one);
    check(grouped.size() == 3 && grouped.front().support.size() == 10);
    out.agents->push_back({{Source::agent_list, 0x60100, Extraction::validated},
                           "instrument",
                           true,
                           true,
                           {},
                           0x20000});
    auto two = freeze(fixture);
    check(two && correlate(**two).size() == 6);
}
namespace {
using namespace agent_raper::hotspot::evidence::rules;
std::optional<Proof> fixture_proof(const agent_raper::hotspot::evidence::Snapshot &snapshot,
                                   const Case &group) {
    auto id = group.support.front();
    auto &env = std::get<Environment>(snapshot.records[id].value);
    if (!env.version)
        return {};
    return Proof{std::to_string(env.version), "fixture", id, group.support.back()};
}
constexpr Approval approval{"test.only", 1, "fixture policy", "contracts", "positive", "negative"};
void regressions(const Rule &rule) {
    auto f = sample();
    auto &out = f.observations;
    out.arguments->push_back(
        option("-javaagent:profiler.jar", {Source::arguments, 1, Extraction::direct}));
    out.arguments->push_back(option("-agentlib:jdwp", {Source::arguments, 2, Extraction::direct}));
    out.flags->push_back(
        option("-XX:+EnableDynamicAgentLoading", {Source::flags, 3, Extraction::direct}));
    out.attachment.listener =
        Listener{{Source::listener, 4, Extraction::direct}, ListenerState::initialized};
    out.vm_history =
        std::unexpected(Reader::failure("Logging disabled", Error::feature_unavailable));
    f.signatures.push_back({{Source::signature, 42, Extraction::direct},
                            "ordinary-string",
                            1,
                            Encoding::ascii,
                            40,
                            MEM_PRIVATE});
    auto frozen = freeze(f);
    check(frozen.has_value());
    auto result = assess(**frozen);
    check(result.incomplete && result.verdict() == "INCONCLUSIVE" && !result.easter_egg());
    Assessment complete{};
    check(complete.verdict() == "INCONCLUSIVE");
    complete.policy_available = true;
    check(complete.verdict() == "CLEAN");
    check(evaluate(**frozen, std::span(&rule, 1), std::span(&approval, 1)).confirmed == 0);
}
}
void rule_contracts() {
    Rule rule{"test.only",
              1,
              State::production,
              "tests",
              "exercise policy",
              "fixture policy",
              L"fixture",
              L"17",
              Attribution::instrumentation,
              Source::environment_list,
              Source::jplis,
              "paired fixture",
              "profiler",
              "synthetic",
              "same owner",
              "contracts",
              "positive",
              "negative",
              fixture_proof,
              [](const agent_raper::hotspot::evidence::Snapshot &, const Case &) { return false; }};
    regressions(rule);
    auto f = sample();
    auto &out = f.observations;
    out.native.clear();
    out.environments->clear();
    out.instrumentation->clear();
    out.attachment.listener = std::unexpected(Reader::failure("Denied", Error::permission_denied));
    auto run = [&]() {
        auto frozen = freeze(f);
        check(frozen.has_value());
        return evaluate(**frozen, std::span(&rule, 1), std::span(&approval, 1));
    };
    check(run().verdict() == "INCONCLUSIVE");
    for (unsigned i = 1; i <= 16; ++i) {
        Environment env{};
        env.origin = {Source::environment_list, 0x60000 + 256 * i, Extraction::validated};
        env.storage = 0x80000 + 256 * i + 8;
        env.version = std::min(i, 15u);
        out.environments->push_back(env);
        out.instrumentation->push_back({{Source::jplis, env.storage - 8, Extraction::validated},
                                        env.origin.address,
                                        false,
                                        false});
        auto result = run();
        check(result.verdict() == "UNCLEAN" && result.confirmed == std::min(i, 15u) &&
              result.easter_egg() == (i >= 15));
        if (i == 11) {
            rule.outcome = Category::warning;
            auto warnings = run();
            check(warnings.verdict() == "INCONCLUSIVE" &&
                  std::ranges::count_if(warnings.decisions, [](const Decision &d) {
                      return d.finding.primary == Category::warning;
                  }) == 11);
            rule.outcome = Category::confirmed;
        }
    }
    for (auto state : {State::disabled, State::experimental, State::validated}) {
        rule.state = state;
        check(!run().confirmed);
    }
    rule.state = State::production;
    rule.revision = 2;
    check(!run().confirmed);
    rule.revision = 1;
    rule.build = L"21";
    check(!run().confirmed);
    rule.build = L"17";
    rule.independent = rule.required;
    check(!run().confirmed);
    rule.independent = Source::jplis;
    rule.excluded = [](const agent_raper::hotspot::evidence::Snapshot &, const Case &) {
        return true;
    };
    check(!run().confirmed);
}
int main() {
    rule_contracts();
    benchmark();
    contracts();
    ownership();
}
