#include "image.hpp"
namespace agent_raper::hotspot {
bool Profile::supports(Capability capability) const {
    switch (capability) {
    case Capability::symbol_length: {
        const auto field = lookup("Symbol", "_length", false);
        return field && field->type == (runtime.family == Family::jdk8 ? "unsigned short" : "u2");
    }
    case Capability::security_version: {
        const auto field = lookup("Abstract_VM_Version", "_vm_security_version", true);
        return runtime.family != Family::jdk8 && field && field->type == "int";
    }
    }
    return false;
}
const Field *Profile::lookup(const std::string &owner, const std::string &name,
                             bool is_static) const {
    const auto it = fields.find({owner, name});
    if (it == fields.end() || it->second.is_static != is_static)
        return nullptr;
    return &it->second;
}

Result<Fields> decode(Image &image, const Table &table, const ScanControl &control) {
    const auto stride = table.layout.stride;
    if (table.address < image.base || table.address % 8 || stride < 48 || stride > 256 ||
        stride % 8)
        return std::unexpected(invalid("Invalid VMStructs table layout."));
    auto position = table.address - image.base;
    Fields fields;
    std::array<std::uint8_t, 256> buffer{};
    for (std::size_t i = 0; i < 8192; ++i) {
        if (auto status = control.checkpoint({Stage::inspection, "HotSpot", "VMStructs"}); !status)
            return std::unexpected(status.error());
        if (!image.copy(position, std::as_writable_bytes(std::span(buffer).first(stride))))
            return std::unexpected(image.failure("Truncated VMStructs table."));
        abi::DecodedEntry entry{};
        auto status = abi::agent_decode_entry({1, 0, buffer.data(), stride}, table.layout,
                                              image.base, image.size, &entry);
        if (status != abi::Status::valid)
            return std::unexpected(invalid("Inconsistent VMStructs entry."));
        if (entry.end) {
            if (!fields.contains({"Klass", "_name"}) || !fields.contains({"oopDesc", "_mark"}))
                return std::unexpected(invalid("Required HotSpot field anchors are missing.",
                                               Error::feature_unavailable));
            return fields;
        }
        std::string owner, name, type;
        if (!image.string_at(entry.owner - image.base, owner) ||
            !image.string_at(entry.name - image.base, name) ||
            (entry.type && !image.string_at(entry.type - image.base, type)))
            return std::unexpected(image.failure("Invalid VMStructs field text."));
        Field field{std::move(type), entry.is_static != 0, entry.location, image.base + position};
        auto [it, inserted] =
            fields.try_emplace(std::make_pair(std::move(owner), std::move(name)), std::move(field));
        if (!inserted && (it->second.location != field.location || it->second.type != field.type ||
                          it->second.is_static != field.is_static))
            return std::unexpected(
                invalid("Conflicting VMStructs fields.", Error::source_conflict));
        position += stride;
    }
    return std::unexpected(invalid("VMStructs terminator was not found."));
}
}
