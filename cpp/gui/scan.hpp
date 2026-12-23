#pragma once
#include <agent_raper/report.hpp>
#include <atomic>
#include <thread>
namespace agent_raper::gui {
enum class Phase { ready, scanning, selecting, completed, error };
struct Flow {
    std::filesystem::path destination;
    std::atomic<Phase> phase{Phase::ready};
    std::atomic<unsigned> progress{};
    std::vector<ProcessIdentity> choices;
    std::filesystem::path report;
    std::string message;
    std::jthread worker;
    void start(std::optional<ProcessIdentity> target = {});
    void run(std::stop_token token, std::optional<ProcessIdentity> target);
};
bool launch(const std::filesystem::path &file);
}
