#include "internal.hpp"
#include <agent_raper/report.hpp>
#include <iostream>
using namespace agent_raper;
using namespace agent_raper::hotspot;
int main(int argc, char **argv) {
    if (argc != 2)
        return 1;
    evidence::Fixture fixture{};
    fixture.stages = {{Stage::inspection, StageState::partial}};
    auto &out = fixture.observations;
    out.target = {123, 42, LR"(C:\private\odd"名<script>&.exe)", IMAGE_FILE_MACHINE_AMD64};
    out.runtime = {
        {0x10000, 4096, L"jvm.dll"}, L"fixture", L"21", Family::jdk21, IMAGE_FILE_MACHINE_AMD64};
    out.attachment.listener = std::unexpected(Diagnostic{Error::permission_denied,
                                                         {Stage::inspection, "fixture", "secret"},
                                                         "private",
                                                         Impact::reduced_coverage,
                                                         false});
    out.changes.counter =
        ClassCounter{{Source::class_counter, 0x10008, Extraction::direct}, 0, false};
    out.arguments->push_back(
        {{Source::arguments, 5, Extraction::direct}, OptionKind::property, "secret", {}, true});
    out.collectors.push_back({"listener", "listener metadata", Execution::failed, "memory read",
                              "Access denied.", 5, 0, 1, 4, std::chrono::nanoseconds{123}});
    auto frozen = evidence::freeze(fixture);
    if (!frozen)
        return 2;
    auto json = report::serialize(**frozen);
    if (json != report::serialize(**frozen) || json.find("private") != json.npos ||
        json.find("secret") != json.npos || json.find('<') != json.npos)
        return 3;
    if (report::quote("\xff") != "\"\xef\xbf\xbd\"" ||
        report::quote("</script>").find('<') != std::string::npos)
        return 4;
    auto files = report::save(**frozen, argv[1]);
    if (!files)
        return 5;
    auto again = report::save(**frozen, argv[1]);
    if (!again || again->html == files->html || report::save(**frozen, files->html))
        return 6;
    std::cout << files->html.filename().string() << '\n';
}
