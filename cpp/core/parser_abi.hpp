#pragma once

#include <cstddef>
#include <cstdint>

namespace agent_raper::abi {
struct BorrowedBuffer {
    std::uint32_t version;
    std::uint32_t reserved;
    const std::uint8_t *data;
    std::uint64_t length;
};
static_assert(sizeof(BorrowedBuffer) == 24 && alignof(BorrowedBuffer) == 8);
static_assert(offsetof(BorrowedBuffer, data) == 8 && offsetof(BorrowedBuffer, length) == 16);

enum class Status : std::uint32_t {
    valid,
    unsupported,
    invalid_buffer,
    invalid_utf8,
    limit_exceeded,
    internal,
    invalid_structure
};

struct TableLayout {
    std::uint64_t offsets[6];
    std::uint64_t stride;
};
struct DecodedEntry {
    std::uint64_t owner;
    std::uint64_t name;
    std::uint64_t type;
    std::uint64_t location;
    std::uint32_t is_static;
    std::uint32_t end;
};
static_assert(sizeof(TableLayout) == 56 && sizeof(DecodedEntry) == 40);
extern "C" Status agent_decode_entry(BorrowedBuffer input, TableLayout layout, std::uint64_t base,
                                     std::uint64_t size, DecodedEntry *output) noexcept;

extern "C" Status agent_validate_utf8(BorrowedBuffer input) noexcept;
}
