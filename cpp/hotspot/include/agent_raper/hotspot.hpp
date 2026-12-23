#pragma once
#include <agent_raper/memory.hpp>
#include <map>

namespace agent_raper::hotspot {
enum class Family { jdk8, jdk17, jdk21, jdk25 };
enum class Capability { symbol_length, security_version };
struct Runtime {
    Module image;
    std::wstring vendor;
    std::wstring version;
    Family family;
    USHORT machine;
};
struct Inspection {
    std::string stage = "Process identity";
    std::wstring vendor, version;
};
struct Field {
    std::string type;
    bool is_static;
    std::uint64_t location;
    Address source;
};
using Fields = std::map<std::pair<std::string, std::string>, Field>;
struct Profile {
    Runtime runtime;
    Fields fields;
    ProcessIdentity target{};
    [[nodiscard]] bool supports(Capability capability) const;
    [[nodiscard]] const Field *lookup(const std::string &owner, const std::string &name,
                                      bool is_static) const;
};
[[nodiscard]] Result<Family> family_for(unsigned major, USHORT machine);
[[nodiscard]] Result<Profile> inspect(const ProcessAccess &process, const Inventory &inventory,
                                      const ScanControl &control = {}, Inspection *trace = nullptr);
}
