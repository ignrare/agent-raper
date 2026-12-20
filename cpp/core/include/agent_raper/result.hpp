#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <optional>
#include <stop_token>
#include <string>
#include <system_error>

namespace agent_raper {
enum class Stage {
    discovery,
    access,
    acquisition,
    inspection,
    observation,
    classification,
    reporting
};
enum class StageState { pending, running, completed, partial, unsupported, failed, canceled };
enum class Error {
    platform,
    permission_denied,
    target_exited,
    identity_changed,
    unsupported_runtime,
    feature_unavailable,
    inaccessible_region,
    read_partial,
    decode_invalid,
    source_conflict,
    deadline_reached,
    canceled,
    memory_budget_exceeded,
    report_write_failed,
    internal
};
enum class Impact { reduced_coverage, stage_stopped, scan_stopped };

struct Context {
    Stage stage;
    std::string subsystem;
    std::string scope;
};

struct Diagnostic {
    Error id;
    Context context;
    std::string message;
    Impact impact;
    bool retryable;
    std::optional<std::error_code> system_error = std::nullopt;
};

template <typename T> using Result = std::expected<T, Diagnostic>;

[[nodiscard]] Diagnostic windows_error(Context context, int code);

struct ScanControl {
    using Clock = std::chrono::steady_clock;
    std::stop_token cancellation;
    Clock::time_point deadline = Clock::time_point::max();

    [[nodiscard]] Result<void> checkpoint(const Context &context,
                                          Clock::time_point now = Clock::now()) const;
};

[[nodiscard]] StageState failure_state(const Diagnostic &error) noexcept;
}
