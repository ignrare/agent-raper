#include <agent_raper/parser.hpp>

#include "parser_abi.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <source_location>
#include <vector>
#include <winerror.h>

namespace {
using namespace agent_raper;

void check(bool passed, std::source_location source = std::source_location::current()) {
    if (!passed) {
        std::cerr << source.function_name() << " failed at line " << source.line() << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void parser_contract() {
    using namespace abi;
    check(agent_validate_utf8({2, 0, nullptr, 0}) == Status::unsupported);
    check(agent_validate_utf8({1, 1, nullptr, 0}) == Status::unsupported);
    check(agent_validate_utf8({1, 0, nullptr, 1}) == Status::invalid_buffer);
    check(agent_validate_utf8({1, 0, nullptr, UINT64_MAX}) == Status::limit_exceeded);
    const Context context{Stage::inspection, "parser", "fixture"};
    check(validate_utf8({}, context).has_value());
    constexpr std::array<std::uint8_t, 4> valid{0, 0xe2, 0x82, 0xac};
    check(validate_utf8(valid, context).has_value());
    const auto invalid = validate_utf8(std::span(valid).first(3), context);
    check(!invalid && invalid.error().id == Error::decode_invalid);
    check(invalid.error().context.scope == "fixture");
    std::vector<std::uint8_t> large(1024 * 1024);
    check(validate_utf8(large, context).has_value());
    large.push_back(0);
    const auto limited = validate_utf8(large, context);
    check(!limited && limited.error().id == Error::memory_budget_exceeded);
}

void diagnostics() {
    const Context context{Stage::access, "windows", "fixture"};
    const Result<int> denied = std::unexpected(windows_error(context, ERROR_ACCESS_DENIED));
    check(!denied && denied.error().id == Error::permission_denied);
    check(denied.error().system_error.value().value() == ERROR_ACCESS_DENIED);
    check(denied.error().context.stage == Stage::access);
    check(failure_state(denied.error()) == StageState::failed);
    const Diagnostic unsupported{Error::unsupported_runtime, context, "Unsupported runtime.",
                                 Impact::stage_stopped, false};
    check(failure_state(unsupported) == StageState::unsupported);
    std::stop_source source;
    const auto now = ScanControl::Clock::now();
    const ScanControl control{source.get_token(), now};
    check(control.checkpoint(context, now - std::chrono::seconds(1)).has_value());
    const auto timeout = control.checkpoint(context, now);
    check(!timeout && timeout.error().id == Error::deadline_reached && timeout.error().retryable);
    source.request_stop();
    const auto canceled = control.checkpoint(context, now);
    check(!canceled && failure_state(canceled.error()) == StageState::canceled);
}
}

int main() {
    parser_contract();
    diagnostics();
}
