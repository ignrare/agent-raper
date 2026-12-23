#include "image.hpp"
#include <filesystem>
#include <winver.h>

namespace agent_raper::hotspot {
Result<Family> family_for(unsigned major, USHORT machine) {
    if (machine == IMAGE_FILE_MACHINE_AMD64) {
        switch (major) {
        case 8:
            return Family::jdk8;
        case 17:
            return Family::jdk17;
        case 21:
            return Family::jdk21;
        case 25:
            return Family::jdk25;
        }
    }
    if (machine != IMAGE_FILE_MACHINE_AMD64)
        return std::unexpected(invalid("Only x64 JVMs are supported.", Error::unsupported_runtime));
    return std::unexpected(invalid("Unsupported Java version. Expected HotSpot 8, 17, 21 or 25.",
                                   Error::unsupported_runtime));
}

namespace {
Diagnostic resource_error(const char *reason, DWORD code) {
    auto error = invalid(reason, Error::feature_unavailable);
    if (code)
        error.system_error = std::error_code(static_cast<int>(code), std::system_category());
    return error;
}
Result<Runtime> identify(const Inventory &inventory, USHORT machine, Inspection &trace) {
    const Module *found = nullptr;
    for (const auto &candidate : inventory.modules) {
        if (!candidate.path ||
            _wcsicmp(std::filesystem::path(*candidate.path).filename().c_str(), L"jvm.dll") != 0)
            continue;
        if (found)
            return std::unexpected(invalid("Ambiguous JVM modules.", Error::source_conflict));
        found = &candidate;
    }
    if (!found || !found->base || found->size > UINTPTR_MAX - found->base || !found->size)
        return std::unexpected(invalid("JVM module unavailable.", Error::feature_unavailable));
    const auto &path = *found->path;
    if (path.size() < 4 || path[1] != L':' || path[2] != L'\\' ||
        GetDriveTypeW(path.substr(0, 3).c_str()) != DRIVE_FIXED)
        return std::unexpected(
            invalid("Local JVM version metadata unavailable.", Error::feature_unavailable));
    DWORD ignored{};
    const auto size = GetFileVersionInfoSizeW(path.c_str(), &ignored);
    if (!size)
        return std::unexpected(
            resource_error("Cannot locate jvm.dll version resource.", GetLastError()));
    if (size > 1024 * 1024)
        return std::unexpected(
            invalid("JVM version resource unavailable.", Error::feature_unavailable));
    std::vector<std::byte> data(size);
    if (!GetFileVersionInfoW(path.c_str(), 0, size, data.data()))
        return std::unexpected(resource_error("Cannot read JVM version resource.", GetLastError()));
    void *value = nullptr;
    UINT length = 0;
    if (!VerQueryValueW(data.data(), L"\\", &value, &length) || length < sizeof(VS_FIXEDFILEINFO))
        return std::unexpected(invalid("Missing JVM file identity."));
    const auto &fixed = *static_cast<VS_FIXEDFILEINFO *>(value);
    if (fixed.dwSignature != VS_FFI_SIGNATURE)
        return std::unexpected(invalid("Invalid version resource."));
    const auto major = HIWORD(fixed.dwFileVersionMS);
    trace.version = std::to_wstring(major) + L"." + std::to_wstring(LOWORD(fixed.dwFileVersionMS)) +
                    L"." + std::to_wstring(HIWORD(fixed.dwFileVersionLS)) + L"." +
                    std::to_wstring(LOWORD(fixed.dwFileVersionLS));
    if (!VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", &value, &length) || length < 4)
        return std::unexpected(invalid("Missing version translation."));
    const auto translation = static_cast<WORD *>(value);
    wchar_t key[80]{};
    swprintf_s(key, L"\\StringFileInfo\\%04x%04x\\CompanyName",
               static_cast<unsigned>(translation[0]), static_cast<unsigned>(translation[1]));
    if (!VerQueryValueW(data.data(), key, &value, &length) || length < 2 || length > 256)
        return std::unexpected(invalid("Missing JVM vendor.", Error::feature_unavailable));
    std::wstring vendor(static_cast<wchar_t *>(value), length - 1);
    trace.vendor = vendor;
    trace.stage = "JVM compatibility";
    auto family = family_for(major, machine);
    if (!family)
        return std::unexpected(family.error());
    return Runtime{*found, std::move(vendor), trace.version, *family, machine};
}
}

Result<Profile> inspect(const ProcessAccess &process, const Inventory &inventory,
                        const ScanControl &control, Inspection *trace) {
    Inspection local;
    auto &details = trace ? *trace : local;
    details = Inspection{};
    if (auto status = control.checkpoint({Stage::inspection, "HotSpot", "runtime"}); !status)
        return std::unexpected(status.error());
    if (auto status = verify_identity(process); !status)
        return std::unexpected(status.error());
    if (inventory.target != process.identity)
        return std::unexpected(
            invalid("Inventory belongs to another process.", Error::identity_changed));
    details.stage = "JVM identification";
    auto runtime = identify(inventory, process.identity.machine, details);
    if (!runtime)
        return std::unexpected(runtime.error());
    auto fetch = [&](Range range) -> Result<std::vector<std::byte>> {
        auto plan = Snapshot::plan(process, std::span(&range, 1), range.length);
        if (!plan)
            return std::unexpected(plan.error());
        auto chunk = plan->next(process, control);
        if (!chunk)
            return std::unexpected(chunk.error());
        return std::move(chunk->value().bytes);
    };
    Image image(runtime->image, fetch);
    details.stage = "HotSpot exports";
    auto table = exports(image);
    if (!table)
        return std::unexpected(table.error());
    details.stage = "HotSpot VMStructs";
    auto fields = decode(image, *table, control);
    if (!fields)
        return std::unexpected(fields.error());
    details.stage = "HotSpot profile validation";
    Profile profile{std::move(*runtime), std::move(*fields), process.identity};
    const auto klass = profile.lookup("Klass", "_name", false);
    const auto mark = profile.lookup("oopDesc", "_mark", false);
    const auto version = profile.lookup("Abstract_VM_Version", "_vm_major_version", true);
    const auto family = profile.runtime.family;
    if (!klass || klass->type != "Symbol*")
        return std::unexpected(
            invalid("Missing or invalid Klass::_name.", Error::feature_unavailable));
    if (!mark || mark->type != (family == Family::jdk8 ? "markOop" : "markWord"))
        return std::unexpected(
            invalid("Missing or invalid oopDesc::_mark.", Error::feature_unavailable));
    if (!version || version->type != "int" || version->location % 4)
        return std::unexpected(
            invalid("Missing or invalid VM major version field.", Error::feature_unavailable));
    if (family == Family::jdk25 && (!profile.supports(Capability::symbol_length) ||
                                    !profile.supports(Capability::security_version)))
        return std::unexpected(
            invalid("Java 25 symbol length or security version field failed validation.",
                    Error::feature_unavailable));
    std::uint32_t major{};
    if (!image.load(version->location - image.base, major))
        return std::unexpected(image.failure("Missing live VM version."));
    const auto expected = family == Family::jdk8 || family == Family::jdk25 ? 25u
                          : family == Family::jdk17                         ? 17u
                                                                            : 21u;
    if (major != expected)
        return std::unexpected(
            invalid("Live VM and file versions disagree.", Error::source_conflict));
    details.stage = "Process identity recheck";
    if (auto status = verify_identity(process); !status)
        return std::unexpected(status.error());
    return profile;
}
}
