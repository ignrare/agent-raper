#pragma once
#include <agent_raper/hotspot.hpp>
#include <array>

namespace agent_raper::hotspot {
enum class Source { arguments, flags, vm_export, environment_list, agent_list, module, jplis };
enum class Extraction { direct, validated };
struct Provenance {
    Source source;
    Address address;
    Extraction extraction;
};
enum class OptionKind {
    java_agent,
    native_agent,
    agent_path,
    property,
    heap_initial,
    heap_maximum,
    extended,
    argument_file,
    other
};
struct Option {
    Provenance origin;
    OptionKind kind;
    std::string key;
    std::optional<std::string> file;
    bool has_parameters;
};
struct ExportFlag {
    Provenance origin;
    std::string name;
    bool enabled;
};
struct Environment {
    Provenance origin;
    std::uint32_t version;
    bool disposed;
    std::array<std::byte, 16> capabilities;
    std::vector<Address> callbacks;
    Address storage;
    bool hook_ever_enabled;
};
struct Agent {
    Provenance origin;
    std::string file;
    bool loaded;
    bool has_options;
    std::optional<bool> dynamic;
    Address module;
};
struct Instrumentation {
    Provenance origin;
    Address environment;
    bool retransformation;
    bool class_hook_registered;
};
struct Observations {
    Result<std::vector<Option>> arguments;
    Result<std::vector<Option>> flags;
    Result<std::vector<ExportFlag>> exports;
    Result<std::vector<Environment>> environments;
    Result<std::vector<Agent>> agents;
    std::optional<Provenance> instrument_module;
    Result<std::vector<Instrumentation>> instrumentation;
};
[[nodiscard]] Result<Observations> collect(const ProcessAccess &process, const Inventory &inventory,
                                           const Profile &profile, const ScanControl &control = {});
}
