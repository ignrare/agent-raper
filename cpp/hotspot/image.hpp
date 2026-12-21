#pragma once
#include "parser_abi.hpp"
#include <agent_raper/hotspot.hpp>
#include <agent_raper/snapshot.hpp>
#include <array>
#include <functional>
namespace agent_raper::hotspot {
Diagnostic invalid(const char *message, Error id = Error::decode_invalid);
using Fetch = std::function<Result<std::vector<std::byte>>(Range)>;
class Image {
  public:
    Image(const Module &module, Fetch fetch);
    const Address base;
    const std::size_t size;
    bool copy(std::uint64_t rva, std::span<std::byte> destination);
    template <typename T> bool load(std::uint64_t rva, T &value) {
        static_assert(std::is_trivially_copyable_v<T>);
        return copy(rva, std::as_writable_bytes(std::span(&value, 1)));
    }
    bool string_at(std::uint64_t rva, std::string &text);
    Diagnostic failure(const char *message) const;

  private:
    Fetch fetch;
    std::map<Address, std::vector<std::byte>> pages;
    std::optional<Diagnostic> error;
};
struct Table {
    Address address;
    abi::TableLayout layout;
};
Result<Table> exports(Image &image);
Result<Fields> decode(Image &image, const Table &table, const ScanControl &control);
}
