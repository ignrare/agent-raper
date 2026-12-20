#include <agent_raper/parser.hpp>

#include "parser_abi.hpp"

namespace agent_raper {
Result<void> validate_utf8(std::span<const std::uint8_t> bytes, const Context &context) {
    const auto fail = [&](Error id, const char *message) {
        return std::unexpected(Diagnostic{id, context, message, Impact::stage_stopped, false});
    };
    switch (abi::agent_validate_utf8({1, 0, bytes.data(), bytes.size()})) {
    case abi::Status::valid:
        return {};
    case abi::Status::unsupported:
        return fail(Error::feature_unavailable, "Unsupported parser interface.");
    case abi::Status::invalid_buffer:
        return fail(Error::decode_invalid, "Invalid input buffer.");
    case abi::Status::invalid_utf8:
        return fail(Error::decode_invalid, "Invalid UTF-8 data.");
    case abi::Status::limit_exceeded:
        return fail(Error::memory_budget_exceeded, "Input exceeds the parser limit.");
    default:
        return fail(Error::internal, "Parser failed internally.");
    }
}
}
