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
    bool policy_available{};
    [[nodiscard]] std::string_view verdict() const {
        if (confirmed)
            return "UNCLEAN";
        return incomplete || !policy_available ? "INCONCLUSIVE" : "CLEAN";
    }
    [[nodiscard]] bool easter_egg() const {
        return confirmed >= 15;
    }
};
[[nodiscard]] Assessment assess(const Snapshot &snapshot);
}
