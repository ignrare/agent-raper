#pragma once
#include <agent_raper/process.hpp>
#include <span>

namespace agent_raper::windows {
using Opener = decltype(&OpenProcess);
inline constexpr DWORD query_rights = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE;
inline constexpr DWORD memory_rights = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE;
Result<ProcessIdentity> identify(HANDLE handle, const Context &context);
Diagnostic open_error(const Context &context, DWORD code);
Result<ProcessAccess> acquire(const ProcessIdentity &expected, Opener open);
Result<Discovery> enumerate(const ScanControl &control, std::optional<std::span<const DWORD>> scope,
                            Opener open);
bool java_name(const wchar_t *name);
}
