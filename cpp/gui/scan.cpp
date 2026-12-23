#include "scan.hpp"
#include <algorithm>
#include <shellapi.h>
#include <shlobj.h>
namespace agent_raper::gui {
namespace {
std::string vendor_name(std::wstring text) {
    if (text.size() > 48)
        text.resize(48);
    for (auto &ch : text)
        if (ch < 32)
            ch = L' ';
    char bytes[200]{};
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), -1, bytes, sizeof(bytes), nullptr, nullptr);
    return bytes;
}
std::filesystem::path reports() {
    PWSTR path = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &path)))
        return {};
    std::filesystem::path root(path);
    CoTaskMemFree(path);
    return root / L"Agent Raper" / L"Reports";
}
}
bool launch(const std::filesystem::path &file) {
    std::error_code ec;
    if (file.extension() != L".html" || file.parent_path() != reports() ||
        !std::filesystem::is_regular_file(file, ec) || std::filesystem::is_symlink(file, ec) || ec)
        return false;
    return reinterpret_cast<INT_PTR>(
               ShellExecuteW(nullptr, L"open", file.c_str(), nullptr, nullptr, SW_SHOW)) > 32;
}
void Flow::start(std::optional<ProcessIdentity> target) {
    if (phase == Phase::scanning || phase == Phase::completed)
        return;
    phase = Phase::scanning;
    progress = target ? 10u : 0u;
    message.clear();
    worker = std::jthread([this, target](std::stop_token token) {
        try {
            run(token, target);
        } catch (...) {
            message = "Scan failed. Try again.";
            phase = Phase::error;
        }
    });
}
void Flow::run(std::stop_token token, std::optional<ProcessIdentity> target) {
    ScanControl control{token, ScanControl::Clock::now() + std::chrono::seconds(90)};
    hotspot::Inspection trace;
    auto fail = [&](const std::string &why) {
        message = token.stop_requested() ? "Scan canceled." : why;
        phase = Phase::error;
    };
    auto diagnostic = [&](const std::string &stage, const Diagnostic &error) {
        auto text = stage + " failed. " + error.message;
        std::string pid = target ? std::to_string(target->pid) : "";
        if (pid.empty() && error.context.stage == Stage::discovery &&
            error.context.scope.find_first_not_of("0123456789") == std::string::npos)
            pid = error.context.scope;
        if (!pid.empty())
            text += "\nPID " + pid;
        if (!trace.vendor.empty())
            text += " | " + vendor_name(trace.vendor);
        if (!trace.version.empty())
            text += " | Java " + vendor_name(trace.version);
        if (error.system_error)
            text += " | Windows error " + std::to_string(error.system_error->value());
        fail(text);
    };
    if (token.stop_requested())
        return fail("Canceled.");
    if (!target) {
        auto found = discover_java(control);
        progress = 10;
        if (!found)
            return diagnostic("Process discovery", found.error());
        if (found->candidates.empty()) {
            if (!found->unavailable.empty())
                return diagnostic("Process discovery", found->unavailable.front());
            return fail("Process discovery failed. No java.exe or javaw.exe found.");
        }
        choices = std::move(found->candidates);
        if (choices.size() > 1) {
            phase = Phase::selecting;
            return;
        }
        target = choices.front();
    }
    progress = 10;
    auto process = open_process(*target);
    if (!process)
        return diagnostic("Process access", process.error());
    if (process->read_failure)
        return diagnostic("Process memory access", *process->read_failure);
    progress = 20;
    auto memory = enumerate_memory(*process, control);
    if (!memory)
        return diagnostic("Memory inventory", memory.error());
    progress = 40;
    auto profile = hotspot::inspect(*process, *memory, control, &trace);
    if (!profile)
        return diagnostic(trace.stage, profile.error());
    progress = 55;
    auto observations = hotspot::collect(*process, *memory, *profile, control);
    if (!observations)
        return diagnostic("Evidence collection", observations.error());
    if (profile->runtime.family == hotspot::Family::jdk25) {
        if (!observations->arguments)
            return diagnostic("Java 25 arguments", observations->arguments.error());
        if (!observations->flags)
            return diagnostic("Java 25 flags", observations->flags.error());
        if (!observations->exports)
            return diagnostic("Java 25 JVMTI exports", observations->exports.error());
    }
    progress = 80;
    using namespace hotspot::evidence;
    const bool partial = std::ranges::any_of(observations->collectors, [](const auto &run) {
        return run.status != hotspot::Execution::completed &&
               run.status != hotspot::Execution::not_applicable;
    });
    auto snapshot =
        freeze({std::move(*observations),
                {},
                {{Stage::acquisition,
                  memory->limitations.empty() ? StageState::completed : StageState::partial},
                 {Stage::inspection, partial ? StageState::partial : StageState::completed},
                 {Stage::observation, StageState::completed}}});
    if (!snapshot)
        return diagnostic("Evidence validation", snapshot.error());
    if (token.stop_requested())
        return fail("Evidence validation failed.");
    progress = 90;
    auto dir = destination.empty() ? reports() : destination;
    if (dir.empty())
        return fail("Reports folder unavailable.");
    auto saved = agent_raper::report::save(**snapshot, dir);
    if (!saved)
        return diagnostic("Report storage", saved.error());
    if (token.stop_requested())
        return fail("Cannot save report.");
    report = saved->html;
    progress = 100;
    phase = Phase::completed;
}
}
