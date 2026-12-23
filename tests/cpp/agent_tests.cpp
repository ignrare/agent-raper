#include "collectors.hpp"
#include "internal.hpp"
#include <agent_raper/assessment.hpp>
#include <agent_raper/evidence.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <source_location>
namespace {
using namespace agent_raper;
using namespace agent_raper::hotspot;
void check(bool value, std::source_location source = std::source_location::current()) {
    if (!value) {
        std::cerr << "Agent check failed at " << source.line() << '\n';
        std::exit(EXIT_FAILURE);
    }
}
template <typename T> void describe(const char *name, const Result<T> &result) {
    std::cout << name << " ";
    if (result)
        std::cout << result->size();
    else
        std::cout << result.error().message;
    std::cout << '\n';
}
void live(DWORD pid, std::string_view mode) {
    const auto found = windows::enumerate({}, std::span(&pid, 1), OpenProcess);
    check(found && found->candidates.size() == 1);
    auto access = open_process(found->candidates.front());
    check(access.has_value());
    auto inventory = enumerate_memory(*access);
    check(inventory.has_value());
    auto profile = inspect(*access, *inventory);
    check(profile.has_value());
    auto reports = collect(*access, *inventory, *profile);
    check(reports.has_value());
    const auto &out = *reports;
    auto evidence_snapshot =
        evidence::freeze({out, {}, {{Stage::inspection, StageState::completed}}});
    check(evidence_snapshot && !evidence::correlate(**evidence_snapshot).empty());
    auto assessment = evidence::assess(**evidence_snapshot);
    check(assessment.confirmed == 0 && assessment.verdict() == "INCONCLUSIVE");
    const auto &runs = out.collectors;
    auto find_run = [&](std::string_view id) -> const CollectorRun & {
        auto it = std::ranges::find(runs, id, &CollectorRun::id);
        check(it != runs.end());
        return *it;
    };
    check(out.arguments && find_run("arguments").reads > 0 &&
          find_run("arguments").observations == out.arguments->size());
    check(find_run("signature").status == Execution::skipped);
    if (!out.private_layout) {
        const auto &gate = find_run("private_layout");
        std::cout << gate.failed_stage << " " << gate.reason << '\n';
        check(gate.status == Execution::failed && !gate.reason.empty());
        check(std::ranges::count_if(runs, [](const auto &run) {
                  return run.failed_stage == "private_layout" && run.status == Execution::skipped &&
                         !run.reads && !run.bytes_requested;
              }) == 8);
        if (out.instrument_module) {
            check(std::ranges::count_if(assessment.decisions, [](const auto &decision) {
                      return decision.finding.primary == evidence::Category::not_verified &&
                             decision.group.support.size() == 8 &&
                             decision.group.dependencies.size() == 1;
                  }) == 1);
        }
    } else
        check(find_run("agent_list").reads > 0);
    std::cout << mode << '\n';
    describe("arguments", out.arguments);
    describe("flags", out.flags);
    describe("exports", out.exports);
    describe("environments", out.environments);
    describe("agents", out.agents);
    describe("instrumentation", out.instrumentation);
    check(out.arguments && out.flags && out.exports && out.exports->size() == 4);
    auto option_seen = [&](std::string_view key) {
        return std::ranges::any_of(*out.arguments,
                                   [&](const Option &value) { return value.key == key; });
    };
    check(option_seen("-Xms") && option_seen("-Xmx"));
    check(option_seen("-javaagent:") == (mode == "startup"));
    if (mode == "startup") {
        check(option_seen("-Dfixture.environment"));
        check(std::ranges::any_of(*out.flags, [](const Option &value) {
            return value.origin.source == Source::flags && value.key == "-XX:+UseSerialGC";
        }));
        if (profile->runtime.family != Family::jdk8)
            check(option_seen("-Dfixture.argfile"));
        check(std::ranges::any_of(*out.arguments, [](const Option &value) {
            return value.kind == OptionKind::java_agent && value.file == "fixture.jar" &&
                   value.has_parameters;
        }));
    }
    check(out.instrument_module.has_value() == (mode == "startup" || mode == "dynamic"));
    if (profile->runtime.family == Family::jdk25) {
        check(!out.environments && !out.agents && !out.instrumentation && !out.changes.history);
        check(evidence::assess(**evidence_snapshot).incomplete);
        return;
    }
    if (!out.environments && out.environments.error().id == Error::feature_unavailable) {
        check(!out.agents && !out.instrumentation);
        check(!GetEnvironmentVariableW(L"AGENT_REQUIRE_PRIVATE_LAYOUT", nullptr, 0));
        return;
    }
    check(out.environments && out.agents);
    if (mode == "no_logs") {
        check(!out.changes.history && !out.vm_history && !out.dll_history);
        check(out.changes.evidence == ChangeEvidence::history_unavailable);
        check(out.agents->empty() && out.environments->empty());
        return;
    }
    if (mode != "clean") {
        check(std::ranges::any_of(out.native, [&](const NativeObservation &item) {
            return item.backing == Backing::verified_image &&
                   item.module == out.instrument_module->address;
        }));
    }
    check(out.attachment.listener.has_value());
    check(out.changes.history && out.changes.counter && out.vm_history);
    check(out.dll_history.has_value() == (profile->runtime.family != Family::jdk8));
    check(out.attachment.dynamic_loads.has_value() == (profile->runtime.family == Family::jdk21));
    if (out.attachment.dynamic_loads)
        check(out.attachment.dynamic_loads->size() == static_cast<std::size_t>(mode == "dynamic"));
    if (mode == "dynamic") {
        check(out.attachment.listener->state == ListenerState::initialized);
        check(out.changes.evidence == ChangeEvidence::operation_observed);
        check(out.changes.counter->value > 0);
        check(std::ranges::any_of(out.vm_history->events, [](const Event &event) {
            return event.kind == EventKind::vm_operation && event.subject == "RedefineClasses";
        }));
        check(std::ranges::any_of(out.changes.history->events, [](const Event &event) {
            return event.kind == EventKind::class_operation && event.subject == "FixtureAgent";
        }));
    } else {
        check(out.changes.evidence == ChangeEvidence::no_retained_event);
    }
    if (mode == "startup")
        check(out.attachment.configuration.size() == 1 &&
              out.attachment.listener->state == ListenerState::inactive);
    if (mode == "clean") {
        check(out.agents->empty() && out.environments->empty() && !out.instrumentation);
        return;
    }
    check(!out.environments->empty());
    check(out.instrumentation &&
          std::ranges::any_of(*out.instrumentation, [](const Instrumentation &value) {
              return value.class_hook_registered;
          }));
    check(std::ranges::any_of(*out.agents, [&](const Agent &agent) {
        return agent.loaded && agent.module == out.instrument_module->address &&
               agent.dynamic.has_value() == (profile->runtime.family == Family::jdk21) &&
               (!agent.dynamic || *agent.dynamic == (mode == "dynamic"));
    }));
    std::stop_source stop;
    stop.request_stop();
    auto canceled = collect(*access, *inventory, *profile, ScanControl{stop.get_token()});
    check(!canceled && canceled.error().id == Error::canceled);
}

void malformed_records() {
    const Module module{0x10000, 4096, std::nullopt};
    Inventory inventory;
    inventory.regions.push_back(
        {module.base, module.size, PAGE_EXECUTE_READ, MEM_IMAGE, std::nullopt});
    const Layout layout{Family::jdk8, {}, {}, 8, 16, 280, 360, 392};
    constexpr Address node = 0x20000;
    std::vector<std::byte> record(393);
    auto put = [&](std::size_t offset, auto value) {
        std::memcpy(record.data() + offset, &value, sizeof(value));
    };
    put(0, Address{0x10100});
    put(8, DWORD{0x71ee});
    put(12, DWORD{0x30010200});
    Reader reader{[&](Address address, std::size_t length) -> Result<std::vector<std::byte>> {
                      if (address == node)
                          return record;
                      check(length == 8 && (address == 0x10008 || address == 0x10108));
                      const Address value = address == 0x10008 ? node : 0x10200;
                      std::vector<std::byte> bytes(8);
                      std::memcpy(bytes.data(), &value, 8);
                      return bytes;
                  },
                  inventory, module};
    auto valid = environments(reader, layout);
    check(valid && valid->size() == 1 && !valid->front().disposed);
    put(8, DWORD{0xdefc});
    auto disposed = environments(reader, layout);
    check(disposed && disposed->front().disposed);
    put(8, DWORD{0x71ee});
    put(16, node);
    check(!environments(reader, layout));
    put(16, Address{0});
    put(40, Address{0x30000});
    check(!environments(reader, layout));
    put(40, Address{0});
    put(12, DWORD{0});
    check(!environments(reader, layout));
    put(12, DWORD{0x30010200});
    record.pop_back();
    check(!environments(reader, layout));
    auto &env = valid->front();
    env.storage = node;
    env.callbacks[4] = 0x10200;
    check(!instrumentation(reader, module, *valid));
}

void contracts() {
    malformed_records();
    const Provenance source{Source::arguments, 0x10000, Extraction::direct};
    auto arg = option("-javaagent:C:\\private\\test.jar=secret", source);
    check(arg.file == "test.jar" && arg.has_parameters);
    check(option("-Dfoo=secret", source).key == "-Dfoo");
    check(option("-XX:+UseG1GC", source).key == "-XX:+UseG1GC");
    check(option("@file", source).kind == OptionKind::argument_file);
    check(option("-Dname=-javaagent:unknown", source).kind == OptionKind::property);
    check(!layout_for(Family::jdk8, GUID{}));
    const Module module{0x10000, 4096, std::nullopt};
    Inventory inventory;
    Layout layout{Family::jdk8, {}, {}, 8, 16, 280, 360, 392};
    Address pointer = 0x20000;
    Reader reader{[&](Address address, std::size_t length) -> Result<std::vector<std::byte>> {
                      std::vector<std::byte> bytes(length);
                      if (address == pointer && length == 40) {
                          std::memcpy(bytes.data() + 32, &pointer, 8);
                          const Address name = 0x30000;
                          std::memcpy(bytes.data(), &name, 8);
                      } else if (address == 0x30000)
                          bytes[0] = std::byte{65};
                      else if (length == 8)
                          std::memcpy(bytes.data(), &pointer, 8);
                      return bytes;
                  },
                  inventory, module};
    auto cycle = agents(reader, layout);
    check(!cycle && cycle.error().id == Error::decode_invalid);
    check(!environments(reader, layout));
    ++pointer;
    check(!environments(reader, layout) && !agents(reader, layout));
    check(!reader.text(UINTPTR_MAX));
    Profile profile{};
    check(!options(reader, profile, Source::arguments));
}
}
int main(int argc, char **argv) {
    if (argc == 1)
        contracts();
    else {
        check(argc == 3);
        live(std::strtoul(argv[1], nullptr, 10), argv[2]);
    }
}
