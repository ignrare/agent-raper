#include "collectors.hpp"

namespace agent_raper::hotspot {
namespace {
constexpr Layout temurin8u514b01{
    Family::jdk8,
    {0x3196c80e, 0x286f, 0x4c74, {0x99, 0x22, 0x3f, 0x0c, 0xdd, 0x32, 0xd5, 0x28}},
    {0xcd761248, 0xe01d, 0x49b3, {0xa0, 0x0c, 0x08, 0x1a, 0x14, 0x30, 0xca, 0x81}},
    8484624,
    8485688,
    280,
    360,
    392,
    {8494736, 8484703, 8501512, 8501488, 0, 144}};
constexpr Layout temurin17_0_21b9{
    Family::jdk17,
    {0x6324868b, 0xf6af, 0x3104, {0x4b, 0x08, 0x38, 0x45, 0xe7, 0x8f, 0xca, 0xa2}},
    {0xae30746f, 0x72ff, 0xc3ee, {0x98, 0x9c, 0x57, 0x4d, 0xab, 0xc5, 0x87, 0x73}},
    12150944,
    12062328,
    296,
    376,
    408,
    {12063092, 12151160, 12126264, 12126232, 12126256, 96}};
constexpr Layout temurin21_0_13b9{
    Family::jdk21,
    {0x8231e750, 0x784a, 0x971d, {0x23, 0xf8, 0x09, 0x03, 0x48, 0x9c, 0xd0, 0x7a}},
    {0x326ca4a5, 0xd925, 0xb382, {0x7a, 0x4e, 0x6f, 0xd0, 0xcb, 0x6c, 0x42, 0xb6}},
    13374496,
    13372960,
    312,
    408,
    440,
    {13288132, 13374712, 13344784, 13344744, 13344776, 96}};
}
const Layout *layout_for(Family family, const GUID &id) {
    for (const auto layout : {&temurin8u514b01, &temurin17_0_21b9, &temurin21_0_13b9})
        if (layout->family == family && IsEqualGUID(layout->jvm, id))
            return layout;
    return nullptr;
}

bool contains(const Module &module, Address address, std::size_t length) {
    return module.size <= UINTPTR_MAX - module.base && address >= module.base &&
           length <= module.size && address - module.base <= module.size - length;
}

Result<GUID> debug_identity(const Reader &reader, const Module &module) {
    auto unavailable = [](const char *reason) {
        return std::unexpected(Reader::failure(reason, Error::feature_unavailable));
    };
    if (!contains(module, module.base, sizeof(IMAGE_DOS_HEADER)))
        return unavailable("DOS header outside image.");
    auto dos = reader.value<IMAGE_DOS_HEADER>(module.base);
    if (!dos)
        return std::unexpected(dos.error());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 64 ||
        static_cast<DWORD>(dos->e_lfanew) >= module.size)
        return unavailable("Invalid DOS signature or PE header offset.");
    auto header = module.base + static_cast<DWORD>(dos->e_lfanew);
    if (!contains(module, header, sizeof(IMAGE_NT_HEADERS64)))
        return unavailable("PE header outside image.");
    auto nt = reader.value<IMAGE_NT_HEADERS64>(header);
    if (!nt)
        return std::unexpected(nt.error());
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt->OptionalHeader.SizeOfImage != module.size ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG)
        return unavailable("Image metadata or debug directory count failed PE validation.");
    const auto dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (!dir.VirtualAddress || dir.Size > 32 * sizeof(IMAGE_DEBUG_DIRECTORY) ||
        dir.Size % sizeof(IMAGE_DEBUG_DIRECTORY) || dir.VirtualAddress >= module.size ||
        dir.Size > module.size - dir.VirtualAddress)
        return unavailable("Missing or invalid debug directory range.");
    std::optional<GUID> id;
    for (std::size_t offset = 0; offset < dir.Size; offset += sizeof(IMAGE_DEBUG_DIRECTORY)) {
        auto record =
            reader.value<IMAGE_DEBUG_DIRECTORY>(module.base + dir.VirtualAddress + offset);
        if (!record)
            return std::unexpected(record.error());
        if (record->Type != IMAGE_DEBUG_TYPE_CODEVIEW)
            continue;
        if (id || !record->AddressOfRawData || record->AddressOfRawData >= module.size ||
            record->SizeOfData < 24 || record->SizeOfData > module.size - record->AddressOfRawData)
            return unavailable("Duplicate or invalid CodeView record.");
        auto data = reader.fetch(module.base + record->AddressOfRawData, 24);
        if (!data)
            return std::unexpected(data.error());
        if (data->size() != 24 || std::memcmp(data->data(), "RSDS", 4) || at<DWORD>(*data, 20) != 1)
            return unavailable("CodeView record failed size, RSDS signature or age validation.");
        id = at<GUID>(*data, 4);
    }
    if (!id)
        return unavailable("No CodeView identity in the debug directory.");
    return *id;
}
}
