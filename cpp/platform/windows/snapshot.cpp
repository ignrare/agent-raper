#include <agent_raper/snapshot.hpp>
#include <algorithm>
#include <limits>

namespace agent_raper {
namespace {
Diagnostic problem(Error id, const char *message) {
    return {id,
            {Stage::acquisition, "snapshot", "selected ranges"},
            message,
            Impact::stage_stopped,
            false};
}
}
Snapshot::Snapshot(ProcessIdentity identity, std::span<const Range> selected, std::size_t total,
                   std::size_t chunk_size)
    : target(std::move(identity)), ranges(selected.begin(), selected.end()), limit(chunk_size),
      state{0, 0, total} {}

Result<Snapshot> Snapshot::plan(const ProcessAccess &process, std::span<const Range> selected,
                                std::size_t budget, std::size_t chunk_size) {
    if (process.read_failure)
        return std::unexpected(*process.read_failure);
    if (!chunk_size || chunk_size > max_read_size || selected.size() > 65536)
        return std::unexpected(problem(Error::memory_budget_exceeded, "Invalid snapshot limits."));
    std::size_t total = 0;
    for (auto range : selected) {
        if (!range.address || !range.length ||
            range.length > std::numeric_limits<Address>::max() - range.address)
            return std::unexpected(problem(Error::inaccessible_region, "Invalid address range."));
        if (range.length > budget - total)
            return std::unexpected(
                problem(Error::memory_budget_exceeded, "Snapshot byte budget exceeded."));
        total += range.length;
    }
    return Snapshot(process.identity, selected, total, chunk_size);
}

Result<std::optional<Chunk>> Snapshot::next(const ProcessAccess &process,
                                            const ScanControl &control) {
    if (state.region == ranges.size())
        return std::optional<Chunk>{};
    if (auto check = control.checkpoint({Stage::acquisition, "snapshot", "chunk"}); !check)
        return std::unexpected(check.error());
    if (process.identity != target)
        return std::unexpected(problem(Error::identity_changed, "The snapshot target changed."));
    const auto range = ranges[state.region];
    const auto address = range.address + offset;
    auto read = read_memory(process, address, std::min(limit, range.length - offset));
    if (read.status != ReadStatus::complete) {
        Error id = Error::inaccessible_region;
        switch (read.status) {
        case ReadStatus::partial:
            id = Error::read_partial;
            break;
        case ReadStatus::exited:
            id = Error::target_exited;
            break;
        case ReadStatus::changed:
            id = Error::source_conflict;
            break;
        case ReadStatus::denied:
            id = Error::permission_denied;
            break;
        default:
            break;
        }
        auto error = problem(id, "The requested snapshot chunk could not be verified.");
        if (read.system_error)
            error.system_error =
                std::error_code(static_cast<int>(read.system_error), std::system_category());
        return std::unexpected(error);
    }
    offset += read.copied;
    state.completed += read.copied;
    if (offset == range.length) {
        offset = 0;
        ++state.region;
    }
    return Chunk{address, std::move(read.bytes), state};
}
}
