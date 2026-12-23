#include "scan.hpp"
#include <algorithm>
#include <iostream>
using namespace agent_raper::gui;
int main(int argc, char **argv) {
    Flow flow;
    flow.destination = std::filesystem::current_path() / L"reports";
    if (launch(flow.destination / L"missing.html"))
        return 1;
    if (argc == 3) {
        flow.start(agent_raper::ProcessIdentity{0, 0, L"java.exe", IMAGE_FILE_MACHINE_AMD64});
        flow.worker.join();
        return flow.phase == Phase::error && flow.report.empty() &&
                       flow.message.contains("Process access") &&
                       flow.message.contains("Windows error 87")
                   ? 0
                   : 2;
    }
    if (argc != 5)
        return 3;
    flow.start();
    flow.worker.join();
    if (flow.phase != Phase::selecting)
        return 4;
    for (int index : {1, 2}) {
        auto found = std::ranges::find(flow.choices, std::stoul(argv[index]),
                                       &agent_raper::ProcessIdentity::pid);
        if (found == flow.choices.end())
            return 5;
        if (index == 2)
            continue;
        Flow canceled;
        std::stop_source source;
        source.request_stop();
        canceled.run(source.get_token(), *found);
        if (canceled.phase != Phase::error || !canceled.report.empty())
            return 6;
        auto begin = std::chrono::steady_clock::now();
        flow.start(*found);
        flow.worker.join();
        if (std::string_view(argv[4]) == "11") {
            std::cout << flow.message << '\n';
            return flow.phase == Phase::error && flow.report.empty() &&
                           !std::filesystem::exists(flow.destination) &&
                           flow.message.contains("JVM compatibility") &&
                           flow.message.contains("Java 11.") &&
                           flow.message.contains("PID " + std::string(argv[1]))
                       ? 0
                       : 9;
        }
        std::cout << "Scan and report ms "
                  << std::chrono::duration_cast<std::chrono::milliseconds>(
                         std::chrono::steady_clock::now() - begin)
                         .count()
                  << '\n';
        if (flow.phase != Phase::completed || flow.progress != 100 ||
            !std::filesystem::exists(flow.report)) {
            std::cerr << flow.message << '\n';
            return 7;
        }
        auto original = flow.report;
        flow.start();
        if (flow.worker.joinable() || flow.report != original)
            return 8;
    }
    return 0;
}
