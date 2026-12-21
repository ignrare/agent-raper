#include "internal.hpp"
#include <agent_raper/hotspot.hpp>
#include <algorithm>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <source_location>

namespace {
using namespace agent_raper;
void check(bool passed, std::source_location source = std::source_location::current()) {
    if (!passed) {
        std::cerr << "Process check failed at " << source.line() << '\n';
        std::exit(EXIT_FAILURE);
    }
}

HANDLE WINAPI denied(DWORD, BOOL, DWORD) {
    SetLastError(ERROR_ACCESS_DENIED);
    return nullptr;
}

HANDLE WINAPI vanished(DWORD, BOOL, DWORD) {
    SetLastError(ERROR_INVALID_PARAMETER);
    return nullptr;
}

HANDLE WINAPI metadata_only(DWORD rights, BOOL inherit, DWORD pid) {
    check(!inherit);
    check(rights == windows::query_rights ||
          rights == (PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE));
    if (rights & PROCESS_VM_READ)
        return denied(rights, inherit, pid);
    return OpenProcess(rights, inherit, pid);
}

DWORD handles() {
    DWORD count{};
    check(GetProcessHandleCount(GetCurrentProcess(), &count) != 0);
    return count;
}

void access_checks(const ProcessIdentity &identity) {
    auto full = open_process(identity);
    check(full && !full->read_failure && verify_identity(*full));
    auto limited = windows::acquire(identity, metadata_only);
    check(limited && limited->read_failure &&
          limited->read_failure->id == Error::permission_denied && verify_identity(*limited));
    auto blocked = windows::acquire(identity, denied);
    check(!blocked && blocked.error().id == Error::permission_denied);
    auto stale = identity;
    ++stale.creation_time;
    auto mismatch = open_process(stale);
    check(!mismatch && mismatch.error().id == Error::identity_changed);
    stale.machine = IMAGE_FILE_MACHINE_I386;
    auto unsupported = open_process(stale);
    check(!unsupported && unsupported.error().id == Error::unsupported_runtime);
}
}

int wmain(int argc, wchar_t **argv) {
    check(argc == 3 || argc == 5);
    const std::array<DWORD, 2> ids{std::wcstoul(argv[1], nullptr, 10),
                                   std::wcstoul(argv[2], nullptr, 10)};
    const std::span<const DWORD> scope(ids);
    auto found = windows::enumerate({}, scope, OpenProcess);
    check(found && found->unavailable.empty());
    if (argc == 3) {
        check(found->candidates.empty());
        return 0;
    }
    check(found->candidates.size() == 2);
    check(!windows::java_name(L"java.exe.bak") && windows::java_name(L"JAVAW.EXE"));
    auto gone = windows::enumerate({}, scope, vanished);
    check(gone && gone->candidates.empty() && gone->unavailable.size() == 2 &&
          gone->unavailable.front().id == Error::target_exited);
    auto blocked = windows::enumerate({}, scope, denied);
    check(blocked && blocked->candidates.empty() && blocked->unavailable.size() == 2 &&
          blocked->unavailable.front().id == Error::permission_denied);
    std::stop_source stop;
    stop.request_stop();
    auto canceled = discover_java(ScanControl{stop.get_token()});
    check(!canceled && canceled.error().id == Error::canceled);
    for (const auto &candidate : found->candidates) {
        const auto expected = std::filesystem::path(argv[3]).parent_path() /
                              (candidate.pid == ids[0] ? L"java.exe" : L"javaw.exe");
        check(std::filesystem::equivalent(candidate.executable, expected));
        check(candidate.creation_time != 0 && candidate.machine == IMAGE_FILE_MACHINE_AMD64);
        access_checks(candidate);
        auto access = open_process(candidate);
        check(access.has_value());
        auto inventory = enumerate_memory(*access);
        check(inventory.has_value());
        auto profile = hotspot::inspect(*access, *inventory);
        ++inventory->target.creation_time;
        auto stale = hotspot::inspect(*access, *inventory);
        check(!stale && stale.error().id == Error::identity_changed);
        const auto major = std::wcstoul(argv[4], nullptr, 10);
        auto expected_family = hotspot::family_for(major, IMAGE_FILE_MACHINE_AMD64);
        if (expected_family) {
            if (!profile)
                std::cerr << profile.error().message << '\n';
            check(profile && profile->runtime.family == *expected_family);
            check(profile->lookup("Klass", "_name", false) != nullptr);
            check(profile->lookup("Klass", "_name", true) == nullptr);
            check(profile->supports(hotspot::Capability::symbol_length));
            check(profile->supports(hotspot::Capability::security_version) == (major != 8));
            std::wcout << profile->runtime.vendor << L" " << profile->runtime.version << L" fields "
                       << profile->fields.size() << L"\n";
        } else {
            check(!profile && profile.error().id == Error::unsupported_runtime);
        }
        const auto before = handles();
        for (int i = 0; i < 10; ++i)
            access_checks(candidate);
        check(handles() == before);
    }
    return 0;
}
