#include "collectors.hpp"
#include <algorithm>
namespace agent_raper::hotspot {
Option option(std::string_view text, Provenance origin) {
    Option out{origin, OptionKind::other, {}, std::nullopt, false};
    for (const auto &[prefix, kind] :
         std::initializer_list<std::pair<std::string_view, OptionKind>>{
             {"-javaagent:", OptionKind::java_agent},
             {"-agentlib:", OptionKind::native_agent},
             {"-agentpath:", OptionKind::agent_path},
             {"-Xms", OptionKind::heap_initial},
             {"-Xmx", OptionKind::heap_maximum},
             {"-XX:", OptionKind::extended},
             {"-D", OptionKind::property},
             {"@", OptionKind::argument_file}}) {
        if (!text.starts_with(prefix) || text.size() == prefix.size())
            continue;
        out.kind = kind;
        out.key = prefix;
        text.remove_prefix(prefix.size());
        const auto equal = text.find('=');
        out.has_parameters = equal != text.npos;
        const auto name = text.substr(0, equal);
        if (kind == OptionKind::java_agent || kind == OptionKind::native_agent ||
            kind == OptionKind::agent_path) {
            auto file = name.substr(name.find_last_of("/\\") + 1);
            if (!file.empty() && file.size() <= 255)
                out.file = std::string(file);
        } else if (kind == OptionKind::property || kind == OptionKind::extended) {
            if (name.size() <= 128 &&
                name.find_first_not_of(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-") ==
                    name.npos)
                out.key += name;
        }
        break;
    }
    return out;
}

Result<std::vector<Option>> options(const Reader &reader, const Profile &profile, Source source) {
    const bool args = source == Source::arguments;
    const auto count_field =
        profile.lookup("Arguments", args ? "_num_jvm_args" : "_num_jvm_flags", true);
    const auto array_field =
        profile.lookup("Arguments", args ? "_jvm_args_array" : "_jvm_flags_array", true);
    if (!count_field || !array_field || count_field->type != "int" ||
        array_field->type != "char**" || !contains(reader.jvm, count_field->location, 4) ||
        !contains(reader.jvm, array_field->location, 8))
        return std::unexpected(
            Reader::failure("Argument metadata unavailable.", Error::feature_unavailable));
    const auto count = reader.value<std::int32_t>(count_field->location);
    const auto array = reader.value<Address>(array_field->location);
    if (!count)
        return std::unexpected(count.error());
    if (!array)
        return std::unexpected(array.error());
    if (*count < 0 || *count > 1024 ||
        (*count && (!*array || *array % 8 || *array > UINTPTR_MAX - 8192)))
        return std::unexpected(Reader::failure("Invalid argument list."));
    std::vector<Option> result;
    std::vector<std::byte> page;
    size_t offset = 0;
    for (int index = 0; index < *count; ++index) {
        const auto slot = *array + sizeof(Address) * static_cast<std::size_t>(index);
        if (offset == page.size()) {
            const auto length =
                std::min(4096 - slot % 4096, sizeof(Address) * static_cast<size_t>(*count - index));
            auto chunk = reader.fetch(slot, length);
            if (!chunk)
                return std::unexpected(chunk.error());
            if (chunk->size() != length)
                return std::unexpected(
                    Reader::failure("Incomplete argument pointers.", Error::read_partial));
            page = std::move(*chunk);
            offset = 0;
        }
        auto text = reader.text(at<Address>(page, offset));
        offset += sizeof(Address);
        if (!text)
            return std::unexpected(text.error());
        if (!args && !text->starts_with("-XX:"))
            text->insert(0, "-XX:");
        result.push_back(option(*text, {source, slot, Extraction::direct}));
    }
    auto current = reader.value<Address>(array_field->location);
    if (!current)
        return std::unexpected(current.error());
    auto size = reader.value<std::int32_t>(count_field->location);
    if (!size)
        return std::unexpected(size.error());
    if (*current != *array || *size != *count)
        return std::unexpected(
            Reader::failure("Argument metadata changed.", Error::source_conflict));
    return result;
}

Result<std::vector<ExportFlag>> export_flags(const Reader &reader, const Profile &profile) {
    std::vector<ExportFlag> result;
    for (auto name : {"_can_access_local_variables", "_can_hotswap_or_post_breakpoint",
                      "_can_post_on_exceptions", "_can_walk_any_space"}) {
        const auto field = profile.lookup("JvmtiExport", name, true);
        if (!field || field->type != "bool" || !contains(reader.jvm, field->location))
            return std::unexpected(
                Reader::failure("JVMTI export unavailable.", Error::feature_unavailable));
        auto value = reader.value<std::uint8_t>(field->location);
        if (!value)
            return std::unexpected(value.error());
        if (*value > 1)
            return std::unexpected(Reader::failure("Invalid JVMTI export."));
        result.push_back(
            {{Source::vm_export, field->location, Extraction::direct}, name, *value != 0});
    }
    return result;
}
}
