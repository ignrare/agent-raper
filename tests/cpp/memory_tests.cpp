#include "memory_fixture.hpp"
#include <agent_raper/signatures.hpp>
#include <agent_raper/snapshot.hpp>
#include <algorithm>
#include <array>
#include <iostream>
#include <limits>

namespace fixture {
void snapshots(const ProcessAccess &access, const Layout &layout) {
    using Clock = ScanControl::Clock;
    const auto half = layout.page / 2;
    const std::array ranges{Range{layout.base, half}, Range{layout.base + half, half}};
    check(!Snapshot::plan(access, ranges, layout.page - 1));
    check(!Snapshot::plan(access, ranges, layout.page, 0));
    auto plan = Snapshot::plan(access, ranges, layout.page, 256);
    check(plan.has_value());
    const auto start = Clock::now();
    auto first = plan->next(access);
    check(first && *first && first->value().progress.completed == 256 &&
          first->value().bytes.front() == std::byte{42});
    std::stop_source source;
    const auto stop = Clock::now();
    source.request_stop();
    auto canceled = plan->next(access, ScanControl{source.get_token()});
    const auto delay = Clock::now() - stop;
    check(!canceled && canceled.error().id == Error::canceled && plan->progress().completed == 256);
    auto timeout = plan->next(access, ScanControl{{}, start});
    check(!timeout && timeout.error().id == Error::deadline_reached);
    std::size_t total = 256;
    while (total < layout.page) {
        auto chunk = plan->next(access);
        check(chunk && *chunk && chunk->value().address == layout.base + total);
        total += chunk->value().bytes.size();
        check(chunk->value().progress.completed == total &&
              chunk->value().progress.total == layout.page);
    }
    const auto duration = Clock::now() - start;
    auto end = plan->next(access);
    check(end && !*end && plan->progress().region == 2);
    std::cout << "snapshot bytes=" << total << " elapsed_us="
              << std::chrono::duration_cast<std::chrono::microseconds>(duration).count()
              << " cancellation_ns="
              << std::chrono::duration_cast<std::chrono::nanoseconds>(delay).count() << '\n';
    const Range invalid{layout.base + layout.page - 1, 2};
    auto split = Snapshot::plan(access, std::span(&invalid, 1), 2);
    check(split.has_value());
    auto partial = split->next(access);
    check(!partial && partial.error().id == Error::read_partial &&
          split->progress().completed == 0);
}
void signatures(const ProcessAccess &access, const Layout &layout) {
    using namespace hotspot;
    auto inventory = enumerate_memory(access);
    check(inventory.has_value());
    const std::array ranges{Range{layout.base, layout.page}};
    constexpr std::string_view token = "fixture-token";
    constexpr std::u16string_view wide = u"fixture-token";
    const auto ascii = std::as_bytes(std::span(token));
    const auto utf16 = std::as_bytes(std::span(wide));
    std::array rules{
        Signature{"ascii", 1, Encoding::ascii, {ascii.begin(), ascii.end()}, MEM_PRIVATE},
        Signature{"wide", 2, Encoding::utf16le, {utf16.begin(), utf16.end()}, MEM_PRIVATE},
        Signature{"binary", 1, Encoding::binary, {ascii.begin(), ascii.end()}, MEM_PRIVATE},
        Signature{"library", 1, Encoding::ascii, {ascii.begin(), ascii.end()}, MEM_IMAGE}};
    auto hits = match_signatures(access, *inventory, ranges, rules);
    check(hits && hits->size() == 4);
    check(hits->at(0).id == "ascii" && hits->at(0).origin.address == layout.base + 32);
    check(hits->at(1).id == "wide" && hits->at(1).origin.address == layout.base + 128);
    check(hits->at(2).id == "binary" && hits->at(3).id == "binary");
    check(match_signatures(access, *inventory, {}, rules)->empty());
    auto limited = match_signatures(access, *inventory, ranges, rules, SignatureBudget{32});
    check(!limited && limited.error().id == Error::memory_budget_exceeded);
    const std::array partial{Range{layout.base + layout.page - 1, 2}};
    auto incomplete = match_signatures(access, *inventory, partial, rules);
    check(!incomplete && incomplete.error().id == Error::inaccessible_region);
    std::stop_source stop;
    stop.request_stop();
    auto canceled =
        match_signatures(access, *inventory, ranges, rules, {}, ScanControl{stop.get_token()});
    check(!canceled && canceled.error().id == Error::canceled);
    rules.front().pattern.clear();
    check(!match_signatures(access, *inventory, ranges, rules));
}
void boundaries(const ProcessAccess &access, const Layout &layout) {
    const auto base = layout.base;
    const auto edge = base + layout.page;
    check(read_memory(access, 0, 1).status == ReadStatus::invalid_request);
    check(read_memory(access, base, 0).status == ReadStatus::invalid_request);
    check(read_memory(access, std::numeric_limits<Address>::max() - 1, 8).status ==
          ReadStatus::invalid_request);
    check(read_memory(access, base, max_read_size + 1).status == ReadStatus::resource_limit);
    const auto page = read_memory(access, base, layout.page);
    check(page.status == ReadStatus::complete && page.bytes.size() == layout.page);
    check(page.bytes.front() == std::byte{42} && page.bytes.back() == std::byte{73});
    const auto split = read_memory(access, edge - 1, 2);
    check(split.status == ReadStatus::partial && split.copied == 1 && split.requested == 2 &&
          split.bytes.size() == 1 && split.bytes.front() == std::byte{73});
    check(read_memory(access, edge, 1).status == ReadStatus::denied);
    check(read_memory(access, edge + layout.page, 1).status == ReadStatus::denied);
}

void injected_reads(const ProcessAccess &access, Address base) {
    windows::MemoryApi api;
    api.read = [](HANDLE, LPCVOID, LPVOID bytes, SIZE_T length, SIZE_T *copied) {
        check(length == 2);
        *static_cast<std::byte *>(bytes) = std::byte{12};
        *copied = 1;
        SetLastError(ERROR_PARTIAL_COPY);
        return FALSE;
    };
    auto partial = windows::read_bounded(access, base, 2, api);
    check(partial.status == ReadStatus::partial && partial.system_error == ERROR_PARTIAL_COPY &&
          partial.bytes.size() == 1 && partial.copied == 1);
    api.read = [](HANDLE, LPCVOID, LPVOID, SIZE_T, SIZE_T *) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    };
    auto denied = windows::read_bounded(access, base, 1, api);
    check(denied.status == ReadStatus::denied && denied.bytes.empty() &&
          denied.system_error == ERROR_ACCESS_DENIED);
    api.query = [](HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION info, SIZE_T) {
        info->State = MEM_FREE;
        return sizeof(*info);
    };
    check(windows::read_bounded(access, base, 1, api).status == ReadStatus::unmapped);
    auto invalid = windows::inventory(access, {}, api);
    check(invalid && !invalid->limitations.empty() &&
          invalid->limitations.front().id == Error::source_conflict);
}

void mappings(const ProcessAccess &access, const Layout &layout) {
    auto inventory = enumerate_memory(access);
    check(inventory.has_value());
    check(inventory->limitations.empty());
    const auto &regions = inventory->regions;
    auto first = std::ranges::find(regions, layout.base, &Region::base);
    check(first != regions.end() && first->size == layout.page &&
          first->protection == PAGE_READONLY && first->type == MEM_PRIVATE);
    auto guard = std::ranges::find(regions, layout.base + 2 * layout.page, &Region::base);
    check(guard != regions.end() && (guard->protection & PAGE_GUARD));
    auto image = std::ranges::find(regions, layout.image, &Region::base);
    check(image != regions.end() && image->type == MEM_IMAGE && image->mapped_file &&
          !image->mapped_file->empty());
    auto module = std::ranges::find(inventory->modules, layout.image, &Module::base);
    check(module != inventory->modules.end() && module->size > 0 &&
          module->path == access.identity.executable);
    std::stop_source stop;
    stop.request_stop();
    auto canceled = enumerate_memory(access, ScanControl{stop.get_token()});
    check(!canceled && canceled.error().id == Error::canceled);
}

void changes(Target &target, const ProcessAccess &access) {
    windows::MemoryApi api;
    api.read = [&](HANDLE handle, LPCVOID pointer, LPVOID bytes, SIZE_T length, SIZE_T *copied) {
        const BOOL ok = ReadProcessMemory(handle, pointer, bytes, length, copied);
        check(ok != FALSE);
        target.protect();
        return ok;
    };
    const auto base = target.layout().base;
    auto changed = windows::read_bounded(access, base, 1, api);
    check(changed.status == ReadStatus::changed && changed.bytes.empty() && changed.copied == 1);
    check(read_memory(access, base, 1).status == ReadStatus::denied);
}

void stress() {
    for (int i = 0; i < 30; ++i) {
        Target target;
        auto access = target.access();
        auto stale = access.identity;
        ++stale.creation_time;
        auto mismatch = open_process(stale);
        check(!mismatch && mismatch.error().id == Error::identity_changed);
        windows::MemoryApi api;
        if (i % 3 == 0) {
            api.query = [&](HANDLE handle, LPCVOID address, PMEMORY_BASIC_INFORMATION info,
                            SIZE_T size) {
                const auto result = VirtualQueryEx(handle, address, info, size);
                target.stop();
                return result;
            };
            auto inventory = windows::inventory(access, {}, api);
            check(!inventory && inventory.error().id == Error::target_exited);
        } else if (i % 3 == 1) {
            int queries = 0;
            api.query = [&](HANDLE handle, LPCVOID address, PMEMORY_BASIC_INFORMATION info,
                            SIZE_T size) {
                const auto result = VirtualQueryEx(handle, address, info, size);
                if (++queries == 2)
                    target.stop();
                return result;
            };
            auto read = windows::read_bounded(access, target.layout().base, 1, api);
            check(read.status == ReadStatus::exited && read.bytes.empty());
        } else {
            api.read = [&](HANDLE handle, LPCVOID address, LPVOID bytes, SIZE_T length,
                           SIZE_T *copied) {
                const BOOL result = ReadProcessMemory(handle, address, bytes, length, copied);
                target.stop();
                return result;
            };
            auto read = windows::read_bounded(access, target.layout().base, 1, api);
            check(read.status == ReadStatus::exited && read.bytes.empty());
        }
        check(read_memory(access, target.layout().base, 1).status == ReadStatus::exited);
    }
}
}

int wmain(int argc, wchar_t **argv) {
    using namespace fixture;
    if (argc == 3 && std::wstring_view(argv[1]) == L"child")
        return child(argv[2]);
    if (argc == 2 && std::wstring_view(argv[1]) == L"stress") {
        stress();
        return 0;
    }
    Target target;
    auto access = target.access();
    boundaries(access, target.layout());
    signatures(access, target.layout());
    snapshots(access, target.layout());
    injected_reads(access, target.layout().base);
    mappings(access, target.layout());
    changes(target, access);
    return 0;
}
