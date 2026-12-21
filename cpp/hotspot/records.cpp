#include "collectors.hpp"
#include <algorithm>
#include <set>

namespace agent_raper::hotspot {
namespace {
template <typename T, typename Decode>
Result<std::vector<T>> walk(const Reader &reader, std::uint32_t rva, std::size_t width,
                            std::size_t link, Decode decode) {
    if (rva >= reader.jvm.size || reader.jvm.size - rva < 8 ||
        reader.jvm.size > UINTPTR_MAX - reader.jvm.base || link + 8 > width || width > 512)
        return std::unexpected(Reader::failure("Invalid record layout."));
    const auto slot = reader.jvm.base + rva;
    auto head = reader.value<Address>(slot);
    if (!head)
        return std::unexpected(head.error());
    std::vector<T> result;
    std::set<Address> visited;
    Address current = *head;
    while (current) {
        if (current % 8 || current < 65536 || current > UINTPTR_MAX - width ||
            visited.size() >= 256 || !visited.insert(current).second)
            return std::unexpected(Reader::failure("Invalid or cyclic metadata list."));
        auto bytes = reader.fetch(current, width);
        if (!bytes)
            return std::unexpected(bytes.error());
        if (bytes->size() != width)
            return std::unexpected(Reader::failure("Truncated metadata record."));
        auto item = decode(current, std::span<const std::byte>(*bytes));
        if (!item)
            return std::unexpected(item.error());
        auto repeated = reader.fetch(current, width);
        if (!repeated)
            return std::unexpected(repeated.error());
        if (*bytes != *repeated)
            return std::unexpected(
                Reader::failure("Metadata changed during inspection.", Error::source_conflict));
        result.push_back(std::move(*item));
        current = at<Address>(*bytes, link);
    }
    auto final_head = reader.value<Address>(slot);
    if (!final_head)
        return std::unexpected(final_head.error());
    if (*final_head != *head)
        return std::unexpected(Reader::failure("List head changed.", Error::source_conflict));
    return result;
}
bool valid_version(std::uint32_t value, Family family) {
    if (value == 0x30010000 || value == 0x30010100 || value == 0x30010200)
        return true;
    const auto major = (value >> 16) & 0xfff;
    return (value & 0xf000ffff) == 0x30000000 && family != Family::jdk8 &&
           (major == 9 || major == 11 || (major == 19 && family == Family::jdk21) ||
            (major == 21 && family == Family::jdk21));
}
}

Result<std::vector<Environment>> environments(const Reader &reader, const Layout &layout) {
    return walk<Environment>(
        reader, layout.environments, layout.hook + 1, 16,
        [&](Address address, std::span<const std::byte> bytes) -> Result<Environment> {
            const auto table = at<Address>(bytes, 0);
            const auto state = at<DWORD>(bytes, 8);
            const auto version = at<DWORD>(bytes, 12);
            const auto hook = at<unsigned char>(bytes, layout.hook);
            if ((state != 0x71ee && state != 0xdefc) || !valid_version(version, layout.family) ||
                !contains(reader.jvm, table, 16) || table % 8 || hook > 1 || layout.callbacks % 8 ||
                40 + layout.callbacks > bytes.size() || layout.capabilities + 16 > bytes.size())
                return std::unexpected(Reader::failure("Unverified JVMTI record."));
            auto function = reader.value<Address>(table + 8);
            if (!function)
                return std::unexpected(function.error());
            if (!contains(reader.jvm, *function) || !reader.executable(*function))
                return std::unexpected(Reader::failure("Invalid JVMTI function table."));
            Environment result{{Source::environment_list, address, Extraction::validated},
                               version,
                               state == 0xdefc,
                               at<std::array<std::byte, 16>>(bytes, layout.capabilities),
                               {},
                               at<Address>(bytes, 32),
                               hook != 0};
            for (std::size_t offset = 40; offset < 40 + layout.callbacks; offset += 8) {
                const auto callback = at<Address>(bytes, offset);
                if (callback && !reader.executable(callback))
                    return std::unexpected(Reader::failure("Unverified JVMTI callback."));
                result.callbacks.push_back(callback);
            }
            return result;
        });
}

Result<std::vector<Agent>> agents(const Reader &reader, const Layout &layout) {
    const bool recent = layout.family == Family::jdk21;
    auto records = walk<Agent>(
        reader, layout.agents, recent ? 88 : 40, 32,
        [&](Address address, std::span<const std::byte> bytes) -> Result<Agent> {
            const std::size_t start = recent ? 40 : 0;
            const auto name = at<Address>(bytes, start);
            const auto parameters = at<Address>(bytes, start + 8);
            const auto module = at<Address>(bytes, start + 16);
            const auto state =
                recent ? static_cast<DWORD>(at<unsigned char>(bytes, 80)) : at<DWORD>(bytes, 28);
            const auto dynamic = recent ? at<unsigned char>(bytes, 84) : 0;
            if (state > 1 || dynamic > 1 ||
                (module && std::ranges::find(reader.inventory.modules, module, &Module::base) ==
                               reader.inventory.modules.end()))
                return std::unexpected(Reader::failure("Unverified agent metadata."));
            auto text = reader.text(name);
            if (!text)
                return std::unexpected(text.error());
            auto file = text->substr(text->find_last_of("/\\") + 1);
            if (file.empty() || file.size() > 255)
                return std::unexpected(Reader::failure("Invalid agent name."));
            return Agent{{Source::agent_list, address, Extraction::validated},
                         std::move(file),
                         state == 1,
                         parameters != 0,
                         recent ? std::optional<bool>(dynamic != 0) : std::nullopt,
                         module};
        });
    if (!records || recent)
        return records;
    if (reader.jvm.size - layout.agents < 16)
        return std::unexpected(Reader::failure("Missing agent list tail."));
    auto tail = reader.value<Address>(reader.jvm.base + layout.agents + 8);
    if (!tail)
        return std::unexpected(tail.error());
    if (*tail != (records->empty() ? 0 : records->back().origin.address))
        return std::unexpected(Reader::failure("Inconsistent agent list.", Error::source_conflict));
    return records;
}

Result<std::vector<Instrumentation>> instrumentation(const Reader &reader, const Module &module,
                                                     std::span<const Environment> records) {
    std::vector<Instrumentation> result;
    for (const auto &record : records) {
        if (record.disposed || !record.storage || record.callbacks.size() < 5)
            continue;
        const auto callback = record.callbacks[4];
        if (!std::ranges::any_of(record.callbacks,
                                 [&](Address target) { return contains(module, target); }))
            continue;
        if (record.storage % 8)
            return std::unexpected(Reader::failure("Invalid instrumentation storage."));
        auto data = reader.fetch(record.storage, 24);
        if (!data)
            return std::unexpected(data.error());
        const auto agent = at<Address>(*data, 8);
        const auto retransform = at<unsigned char>(*data, 16);
        if (data->size() != 24 || !agent || agent % 8 || agent > UINTPTR_MAX - 88 ||
            retransform > 1 || record.storage != agent + (retransform ? 32 : 8) ||
            at<Address>(*data, 0) != record.origin.address)
            return std::unexpected(Reader::failure("Inconsistent instrumentation references."));
        auto owner = reader.fetch(agent, 88);
        if (!owner)
            return std::unexpected(owner.error());
        if (owner->size() != 88 || !at<Address>(*owner, 0) || !at<Address>(*owner, 56) ||
            !at<Address>(*owner, 80) ||
            at<Address>(*owner, retransform ? 32 : 8) != record.origin.address ||
            at<Address>(*owner, retransform ? 40 : 16) != agent)
            return std::unexpected(Reader::failure("Incomplete instrumentation record."));
        result.push_back({{Source::jplis, agent, Extraction::validated},
                          record.origin.address,
                          retransform != 0,
                          callback && contains(module, callback)});
    }
    return result;
}
}
