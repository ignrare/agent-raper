#pragma once
#include <agent_raper/evidence.hpp>
namespace agent_raper::hotspot::evidence {
struct Decision {
    Case group;
    Finding finding;
    std::string rule;
    unsigned revision{};
};
struct Assessment {
    std::vector<Decision> decisions;
    bool incomplete{};
    size_t confirmed{};
    [[nodiscard]] std::string_view verdict() const {
        return confirmed ? "UNCLEAN" : "CLEAN";
    }
    [[nodiscard]] bool easter_egg() const {
        return confirmed >= 15;
    }
};
[[nodiscard]] Assessment assess(const Snapshot &snapshot);
}
