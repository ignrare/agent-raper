#pragma once
#include <agent_raper/observations.hpp>
#include <agent_raper/snapshot.hpp>

namespace agent_raper::hotspot {
enum class Encoding { binary, ascii, utf16le };
struct Signature {
    std::string id;
    unsigned revision;
    Encoding encoding;
    std::vector<std::byte> pattern;
    DWORD region_type;
};
struct SignatureHit {
    Provenance origin;
    std::string id;
    unsigned revision;
    Encoding encoding;
    Address region;
    DWORD region_type;
};
struct SignatureBudget {
    std::size_t bytes = 256 * 1024;
    std::size_t hits = 128;
    std::chrono::milliseconds duration{250};
};
[[nodiscard]] Result<std::vector<SignatureHit>>
match_signatures(const ProcessAccess &process, const Inventory &inventory,
                 std::span<const Range> selected, std::span<const Signature> rules,
                 SignatureBudget budget = {}, ScanControl control = {});
}
