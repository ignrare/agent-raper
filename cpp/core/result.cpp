#include <agent_raper/result.hpp>

#include <utility>
#include <winerror.h>

namespace agent_raper {
Diagnostic windows_error(Context context, int code) {
    const std::error_code cause(code, std::system_category());
    if (code == ERROR_ACCESS_DENIED) {
        return {Error::permission_denied,
                std::move(context),
                "Windows denied access.",
                Impact::stage_stopped,
                false,
                cause};
    }
    if (code == ERROR_TIMEOUT) {
        return {Error::deadline_reached,
                std::move(context),
                "The operation timed out.",
                Impact::stage_stopped,
                true,
                cause};
    }
    return {Error::platform,
            std::move(context),
            "A Windows operation failed.",
            Impact::stage_stopped,
            false,
            cause};
}

Result<void> ScanControl::checkpoint(const Context &context, Clock::time_point now) const {
    if (cancellation.stop_requested()) {
        return std::unexpected(
            Diagnostic{Error::canceled, context, "Scan canceled.", Impact::scan_stopped, false});
    }
    if (now >= deadline) {
        return std::unexpected(Diagnostic{Error::deadline_reached, context,
                                          "Scan deadline reached.", Impact::scan_stopped, true});
    }
    return {};
}

StageState failure_state(const Diagnostic &error) noexcept {
    if (error.id == Error::canceled) {
        return StageState::canceled;
    }
    if (error.id == Error::unsupported_runtime || error.id == Error::feature_unavailable) {
        return StageState::unsupported;
    }
    return error.impact == Impact::reduced_coverage ? StageState::partial : StageState::failed;
}
}
