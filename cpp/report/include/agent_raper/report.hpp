#pragma once
#include <agent_raper/assessment.hpp>
#include <filesystem>
namespace agent_raper::report {
struct Files {
    std::filesystem::path json, html;
};
[[nodiscard]] std::string serialize(const hotspot::evidence::Snapshot &snapshot);
[[nodiscard]] Result<Files> save(const hotspot::evidence::Snapshot &snapshot,
                                 const std::filesystem::path &directory);
}
