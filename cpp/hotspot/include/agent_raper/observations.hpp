#pragma once
#include <agent_raper/hotspot.hpp>
#include <array>

namespace agent_raper::hotspot {
enum class Source {
    arguments,
    flags,
    vm_export,
    environment_list,
    agent_list,
    module,
    jplis,
    listener,
    class_counter,
    class_log,
    vm_log,
    dll_log,
    mapping,
    callback,
    signature
};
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
enum class ListenerState { inactive, initializing, initialized };
struct Listener {
    Provenance origin;
    ListenerState state;
};
struct Attachment {
    std::vector<Option> configuration;
    Result<Listener> listener;
    std::optional<std::vector<Provenance>> dynamic_loads;
};
enum class EventKind {
    vm_operation,
    class_operation,
    library_load,
    library_unload,
    library_attempt,
    other
};
struct Event {
    Provenance origin;
    EventKind kind;
    double uptime;
    std::string subject;
    std::optional<unsigned> count;
};
struct History {
    Provenance origin;
    std::size_t capacity;
    bool rollover_possible;
    std::vector<Event> events;
};
struct ClassCounter {
    Provenance origin;
    std::uint64_t value;
    bool boolean_only;
};
enum class ChangeEvidence {
    history_unavailable,
    no_retained_event,
    operation_requested,
    operation_observed
};
struct ClassChanges {
    Result<ClassCounter> counter;
    Result<History> history;
    ChangeEvidence evidence;
};
enum class Backing { private_executable, verified_image, unresolved };
struct NativeObservation {
    Provenance origin;
    Backing backing;
    Address region;
    std::optional<Address> module;
    std::optional<Address> environment;
    std::optional<size_t> callback_index{};
};
enum class Execution { completed, skipped, failed, partial, not_applicable };
struct CollectorRun {
    std::string id, requires_feature;
    Execution status = Execution::completed;
    std::string failed_stage, reason;
    std::optional<int> windows_error;
    size_t observations{}, reads{}, bytes_requested{};
    std::chrono::nanoseconds elapsed{};
};
struct Observations {
    Result<std::vector<Option>> arguments;
    Result<std::vector<Option>> flags;
    Result<std::vector<ExportFlag>> exports;
    Result<std::vector<Environment>> environments;
    Result<std::vector<Agent>> agents;
    std::optional<Provenance> instrument_module;
    Result<std::vector<Instrumentation>> instrumentation;
    Attachment attachment;
    ClassChanges changes;
    Result<History> vm_history;
    Result<History> dll_history;
    std::vector<NativeObservation> native;
    ProcessIdentity target{};
    Runtime runtime{};
    std::vector<CollectorRun> collectors{};
    bool private_layout{};
};
[[nodiscard]] Result<Observations> collect(const ProcessAccess &process, const Inventory &inventory,
                                           const Profile &profile, const ScanControl &control = {});
}
