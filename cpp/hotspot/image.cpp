#include "image.hpp"
#include <algorithm>
#include <cstring>

namespace agent_raper::hotspot {
Diagnostic invalid(const char *message, Error id) {
    return {id, {Stage::inspection, "HotSpot", "jvm.dll"}, message, Impact::stage_stopped, false};
}
Image::Image(const Module &module, Fetch source)
    : base(module.base), size(module.size), fetch(std::move(source)) {}
Diagnostic Image::failure(const char *message) const {
    return error.value_or(invalid(message));
}

bool Image::copy(std::uint64_t rva, std::span<std::byte> destination) {
    constexpr std::size_t page_size = 4096;
    constexpr std::size_t max_pages = 1024;
    if (error || rva >= size || destination.size() > size - rva || size > UINTPTR_MAX - base)
        return false;
    while (!destination.empty()) {
        const auto start = rva - rva % page_size;
        auto it = pages.find(start);
        if (it == pages.end()) {
            if (pages.size() >= max_pages) {
                error = invalid("Metadata byte budget exceeded.", Error::memory_budget_exceeded);
                return false;
            }
            const auto count = std::min(page_size, size - start);
            auto bytes = fetch({base + start, count});
            if (!bytes) {
                error = bytes.error();
                return false;
            }
            if (bytes->size() != count) {
                error = invalid("Truncated metadata page.", Error::read_partial);
                return false;
            }
            it = pages.emplace(start, std::move(*bytes)).first;
        }
        const auto offset = rva - start;
        const auto length = std::min(destination.size(), it->second.size() - offset);
        std::memcpy(destination.data(), it->second.data() + offset, length);
        destination = destination.subspan(length);
        rva += length;
    }
    return true;
}

bool Image::string_at(std::uint64_t rva, std::string &text) {
    text.clear();
    for (unsigned i = 0; i < 512; ++i) {
        char ch{};
        if (!load(rva++, ch))
            return false;
        if (!ch)
            return !text.empty();
        if (ch < 32 || ch > 126)
            return false;
        text.push_back(ch);
    }
    return false;
}

Result<Table> exports(Image &image) {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 nt{};
    if (!image.load(0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 64 ||
        !image.load(static_cast<DWORD>(dos.e_lfanew), nt) || nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.OptionalHeader.SizeOfImage != image.size || !nt.OptionalHeader.NumberOfRvaAndSizes)
        return std::unexpected(image.failure("Invalid x64 JVM image."));
    const auto directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY symbols{};
    if (!directory.VirtualAddress || directory.Size < sizeof(symbols) ||
        directory.VirtualAddress >= image.size ||
        directory.Size > image.size - directory.VirtualAddress ||
        !image.load(directory.VirtualAddress, symbols) || symbols.NumberOfNames > 65536 ||
        symbols.NumberOfFunctions > 65536)
        return std::unexpected(image.failure("Invalid export directory."));
    constexpr std::array<std::string_view, 8> names{
        "gHotSpotVMStructEntryTypeNameOffset",   "gHotSpotVMStructEntryFieldNameOffset",
        "gHotSpotVMStructEntryTypeStringOffset", "gHotSpotVMStructEntryIsStaticOffset",
        "gHotSpotVMStructEntryOffsetOffset",     "gHotSpotVMStructEntryAddressOffset",
        "gHotSpotVMStructEntryArrayStride",      "gHotSpotVMStructs"};
    std::array<std::uint64_t, 8> values{};
    for (std::size_t index = 0; index < names.size(); ++index) {
        std::size_t low = 0, high = symbols.NumberOfNames;
        bool found = false;
        while (low < high) {
            const auto mid = low + (high - low) / 2;
            DWORD name{};
            std::string label;
            if (!image.load(symbols.AddressOfNames + mid * sizeof(DWORD), name) ||
                !image.string_at(name, label))
                return std::unexpected(image.failure("Invalid export name."));
            if (label < names[index]) {
                low = mid + 1;
                continue;
            }
            if (label > names[index]) {
                high = mid;
                continue;
            }
            WORD ordinal{};
            DWORD slot{};
            if (!image.load(symbols.AddressOfNameOrdinals + mid * sizeof(WORD), ordinal) ||
                ordinal >= symbols.NumberOfFunctions ||
                !image.load(symbols.AddressOfFunctions + ordinal * sizeof(DWORD), slot) || !slot ||
                slot % 8 ||
                (slot >= directory.VirtualAddress &&
                 slot - directory.VirtualAddress < directory.Size) ||
                !image.load(slot, values[index]))
                return std::unexpected(image.failure("Invalid VMStructs export address."));
            found = true;
            break;
        }
        if (!found)
            return std::unexpected(
                invalid("Required VMStructs exports are unavailable.", Error::feature_unavailable));
    }
    return Table{values[7],
                 {{values[0], values[1], values[2], values[3], values[4], values[5]}, values[6]}};
}
}
