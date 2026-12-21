#pragma once
#include <agent_raper/memory.hpp>
#include <span>

namespace agent_raper {
struct Range {
    Address address;
    std::size_t length;
};
struct Progress {
    std::size_t region;
    std::size_t completed;
    std::size_t total;
};
struct Chunk {
    Address address;
    std::vector<std::byte> bytes;
    Progress progress;
};

class Snapshot {
  public:
    static Result<Snapshot> plan(const ProcessAccess &process, std::span<const Range> selected,
                                 std::size_t budget, std::size_t chunk_size = max_read_size);
    [[nodiscard]] Result<std::optional<Chunk>> next(const ProcessAccess &process,
                                                    const ScanControl &control = {});
    [[nodiscard]] Progress progress() const noexcept {
        return state;
    }

  private:
    Snapshot(ProcessIdentity identity, std::span<const Range> selected, std::size_t total,
             std::size_t chunk_size);
    ProcessIdentity target;
    std::vector<Range> ranges;
    std::size_t limit;
    Progress state;
    std::size_t offset = 0;
};
}
