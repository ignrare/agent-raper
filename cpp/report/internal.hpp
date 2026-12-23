#pragma once
#include <string>
namespace agent_raper::report {
std::string shell(std::string_view json);
std::string quote(std::string_view text);
}
