#include "internal.hpp"
#include <agent_raper/report.hpp>
#include <format>
#include <objbase.h>
namespace agent_raper::report {
namespace {
using namespace hotspot::evidence;
std::string_view observation(const Record &record) {
    using namespace hotspot;
    if (auto value = std::get_if<Agent>(&record.value))
        return value->loaded ? "Loaded agent" : "Agent registration";
    if (auto value = std::get_if<Environment>(&record.value))
        return value->disposed ? "Disposed tooling environment" : "Active tooling environment";
    if (auto value = std::get_if<Listener>(&record.value))
        return std::array{"Attach listener inactive", "Attach listener starting",
                          "Attach listener initialized"}[static_cast<size_t>(value->state)];
    if (auto value = std::get_if<Instrumentation>(&record.value))
        return value->class_hook_registered ? "Class hook registered"
                                            : "Instrumentation environment";
    if (auto value = std::get_if<ClassCounter>(&record.value))
        return value->value ? "Class operations recorded" : "No class operations counted";
    if (auto value = std::get_if<ExportFlag>(&record.value))
        return value->enabled ? "Tooling feature enabled" : "Tooling feature disabled";
    if (auto value = std::get_if<Option>(&record.value)) {
        if (value->kind == OptionKind::java_agent)
            return "Java agent option";
        if (value->kind == OptionKind::agent_path || value->kind == OptionKind::native_agent)
            return "Native agent option";
        return "JVM configuration option";
    }
    if (auto value = std::get_if<NativeObservation>(&record.value))
        return std::array{"Private executable memory", "Verified image mapping",
                          "Unknown memory backing"}[static_cast<size_t>(value->backing)];
    if (std::holds_alternative<Diagnostic>(record.value))
        return "Check unavailable";
    if (std::holds_alternative<Event>(record.value))
        return "Retained runtime event";
    if (std::holds_alternative<SignatureHit>(record.value))
        return "Pattern match";
    return "Instrumentation module present";
}
std::string utf8(std::wstring_view value) {
    if (value.empty())
        return {};
    const int length = static_cast<int>(value.size());
    int size = WideCharToMultiByte(CP_UTF8, 0, value.data(), length, nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<size_t>(size), '\0');
    if (size)
        WideCharToMultiByte(CP_UTF8, 0, value.data(), length, result.data(), size, nullptr,
                            nullptr);
    return result;
}
template <class Range, class Encode> std::string array(const Range &items, Encode encode) {
    std::string result = "[";
    for (const auto &item : items) {
        if (result.size() > 1)
            result += ',';
        result += encode(item);
    }
    return result + "]";
}
Diagnostic failure() {
    return {Error::report_write_failed,
            {Stage::reporting, "report", "local files"},
            "Cannot save local report.",
            Impact::stage_stopped,
            true};
}
bool write(const std::filesystem::path &path, std::string_view data) {
    if (data.size() > MAXDWORD)
        return false;
    OwnedHandle file(CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                 FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE)
        return false;
    DWORD written{};
    if (WriteFile(file.get(), data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
        written == data.size() && FlushFileBuffers(file.get()))
        return true;
    file.reset();
    DeleteFileW(path.c_str());
    return false;
}
}
std::string quote(std::string_view text) {
    if (text.empty())
        return "\"\"";
    auto length = static_cast<int>(text.size());
    int count = MultiByteToWideChar(CP_UTF8, 0, text.data(), length, nullptr, 0);
    std::wstring wide(static_cast<size_t>(count), L'\0');
    if (count)
        MultiByteToWideChar(CP_UTF8, 0, text.data(), length, wide.data(), count);
    std::string result = "\"";
    for (unsigned char c : utf8(wide)) {
        if (c < 32 || c == '<' || c == '>' || c == '&' || c == '"' || c == '\\')
            result += std::format("\\u{:04x}", c);
        else
            result += static_cast<char>(c);
    }
    return result + "\"";
}
std::string serialize(const agent_raper::hotspot::evidence::Snapshot &snapshot) {
    static constexpr std::string_view categories[] = {"legitimate", "warning", "confirmed",
                                                      "not_verified", "unattributed_modifications"};
    static constexpr std::string_view sources[] = {
        "arguments", "flags",   "vm_export", "environment_list", "agent_list",
        "module",    "jplis",   "listener",  "class_counter",    "class_log",
        "vm_log",    "dll_log", "mapping",   "callback",         "signature"};
    static constexpr std::string_view reasons[] = {"identity", "coverage", "contradiction",
                                                   "proof"};
    const auto assessment = assess(snapshot);
    const auto &fixture = snapshot.fixture;
    const auto &path = fixture.observations.target.executable;
    auto name = path.substr(path.find_last_of(L"/\\") + 1);
    auto stages = array(fixture.stages, [](const auto &stage) {
        return std::format(R"({{"stage":{},"state":{}}})", static_cast<int>(stage.first),
                           static_cast<int>(stage.second));
    });
    auto collectors = array(fixture.observations.collectors, [](const hotspot::CollectorRun &run) {
        constexpr std::array statuses{"completed", "skipped", "failed", "partial",
                                      "not_applicable"};
        return std::format(
            R"({{"id":{},"status":{},"requires":{},"observations":{},"failed_stage":{},"windows_error":{},"reason":{},"duration_ns":{},"reads":{},"bytes_requested":{}}})",
            quote(run.id), quote(statuses.at(static_cast<size_t>(run.status))),
            quote(run.requires_feature), run.observations, quote(run.failed_stage),
            run.windows_error ? std::to_string(*run.windows_error) : "null", quote(run.reason),
            run.elapsed.count(), run.reads, run.bytes_requested);
    });
    auto cases = array(assessment.decisions, [&](const Decision &item) {
        auto &finding = item.finding;
        auto support = array(item.group.support, [&](size_t id) {
            const auto &record = snapshot.records.at(id);
            auto error = std::get_if<Diagnostic>(&record.value);
            return std::format(
                R"({{"id":{},"observation":{},"repeated":{},"source":{},"available":{},"error":{}}})",
                id, quote(observation(record)), record.reproduction == Reproduction::consistent,
                quote(sources[static_cast<size_t>(record.source)]), !error,
                error ? std::to_string(static_cast<int>(error->id)) : "null");
        });
        return std::format(
            R"({{"category":{},"insufficient":{},"partial":{},"rule":{},"revision":{},"support":{},"attribution":{}}})",
            finding.primary ? quote(categories[static_cast<size_t>(*finding.primary)]) : "null",
            finding.insufficient ? quote(reasons[static_cast<size_t>(*finding.insufficient)])
                                 : "null",
            finding.partial_coverage, quote(item.rule), item.revision, support,
            quote(std::array{"unresolved", "JVMTI environment", "Java instrumentation",
                             "agent registry"}[static_cast<size_t>(item.group.attribution)]));
    });
    return std::format(
        R"({{"schema":2,"process":{},"pid":{},"vendor":{},"jvm":{},"verdict":{},"incomplete":{},"confirmed":{},"policy_available":{},"runtime_support":{},"collectors":{},"stages":{},"cases":{}}})",
        quote(utf8(name)), fixture.observations.target.pid,
        quote(utf8(fixture.observations.runtime.vendor)),
        quote(utf8(fixture.observations.runtime.version)), quote(assessment.verdict()),
        assessment.incomplete, assessment.confirmed, assessment.policy_available,
        quote(fixture.observations.private_layout ? "verified_private_layout"
                                                  : "exported_metadata_only"),
        collectors, stages, cases);
}
Result<Files> save(const agent_raper::hotspot::evidence::Snapshot &snapshot,
                   const std::filesystem::path &directory) {
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    GUID id{};
    if (ec || FAILED(CoCreateGuid(&id)))
        return std::unexpected(failure());
    wchar_t guid[40]{};
    if (!StringFromGUID2(id, guid, 40))
        return std::unexpected(failure());
    const auto stamp = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    auto base = std::format(L"scan-{:%Y%m%d-%H%M%S}-{}", stamp, std::wstring_view(guid + 1, 36));
    Files files{directory / (base + L".json"), directory / (base + L".html")};
    auto json = serialize(snapshot);
    auto html = shell(json);
    if (!write(files.json, json))
        return std::unexpected(failure());
    if (!write(files.html, html)) {
        DeleteFileW(files.json.c_str());
        return std::unexpected(failure());
    }
    return files;
}
}
