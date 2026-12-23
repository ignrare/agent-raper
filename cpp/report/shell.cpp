#include "internal.hpp"
#include "resources.hpp"
#include <format>
namespace agent_raper::report {
std::string shell(std::string_view json) {
    static constexpr std::string_view paths[] = {
#include "material_paths.inc"
    };
    static constexpr std::string_view names[] = {"Overview",   "JVMTI",         "Java Agents",
                                                 "Attach",     "Class Changes", "Memory",
                                                 "Signatures", "Documentation"};
    static_assert(std::size(names) == std::size(paths));
    std::string nav;
    for (size_t i = 0; i < std::size(names); ++i) {
        nav += std::format(
            R"(<button type="button" aria-pressed="{}"><svg aria-hidden="true" viewBox="0 -960 960 960"><path d="{}"></path></svg>{}</button>)",
            i == 0, paths[i], names[i]);
    }
    std::string result(page);
    result.replace(result.find("$navigation"), 11, nav);
    std::string notice;
    for (char c : license) {
        if (c == '<')
            notice += "&lt;";
        else if (c == '&')
            notice += "&amp;";
        else
            notice += c;
    }
    result.replace(result.find("$license"), 8, notice);
    result.replace(result.find("$payload"), 8, json);
    return result;
}
}
