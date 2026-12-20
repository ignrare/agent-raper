#pragma once

#include <agent_raper/result.hpp>

#include <span>

namespace agent_raper {
[[nodiscard]] Result<void> validate_utf8(std::span<const std::uint8_t> bytes,
                                         const Context &context);
}
