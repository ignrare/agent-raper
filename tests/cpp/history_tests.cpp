#include "collectors.hpp"
#include <cstdlib>
#include <iostream>
#include <source_location>
namespace {
using namespace agent_raper;
using namespace agent_raper::hotspot;
void check(bool value, std::source_location source = std::source_location::current()) {
    if (!value) {
        std::cerr << "History check failed at " << source.line() << '\n';
        std::exit(EXIT_FAILURE);
    }
}

template <typename T> void put(std::vector<std::byte> &bytes, std::size_t offset, T value) {
    check(bytes.size() >= offset + sizeof(T));
    std::memcpy(bytes.data() + offset, &value, sizeof(T));
}

void logs() {
    const Module module{0x10000, 4096, std::nullopt};
    Inventory inventory;
    const Layout layout{Family::jdk17, {}, {}, 0, 0, 0, 0, 0, {0, 0, 8, 8, 8, 96}};
    Address log = 0x20000;
    DWORD next = 1;
    bool changing = false;
    bool truncated = false;
    std::array<std::string, 2> lines{R"(Unloaded dll "C:\local\example.dll" [0x10000])",
                                     R"(Loaded shared library C:\local\example.dll)"};
    unsigned reads = 0;
    Reader reader{[&](Address address, std::size_t length) -> Result<std::vector<std::byte>> {
                      std::vector<std::byte> bytes(length);
                      if (address == module.base + 8)
                          put(bytes, 0, log);
                      else if (address == log + 96) {
                          put(bytes, 0, DWORD{2});
                          put(bytes, 4, next);
                          put(bytes, 8, DWORD{2});
                          put(bytes, 16, Address{0x30000});
                      } else {
                          check(address == 0x30000 || address == 0x30000 + 280);
                          const auto index = (address - 0x30000) / 280;
                          put(bytes, 0, index == 0 ? 2.0 : 1.0);
                          put(bytes, 16, address + 24);
                          const auto &line = lines[index];
                          std::memcpy(bytes.data() + 24, line.data(), line.size());
                          if (changing && ++reads == 2)
                              bytes[25] = std::byte{1};
                          if (truncated)
                              bytes.pop_back();
                      }
                      return bytes;
                  },
                  inventory, module};
    auto result = history(reader, layout, Source::dll_log);
    check(result && result->rollover_possible && result->events.size() == 2);
    check(result->events[0].kind == EventKind::library_load &&
          result->events[1].kind == EventKind::library_unload);
    check(result->events[1].subject == "example.dll" &&
          result->events[0].uptime < result->events[1].uptime);
    lines = {"Executing VM operation: ThreadDump done", "Executing VM operation: ThreadDump"};
    auto operations = history(reader, layout, Source::vm_log);
    check(operations && operations->events[0].kind == EventKind::vm_operation);
    lines = {"redefined class name=Test, count=2", "redefined class name=Test, count=1x"};
    auto classes = history(reader, layout, Source::class_log);
    check(classes && classes->events[0].kind == EventKind::other && classes->events[1].count == 2u);
    next = 0;
    auto reversed = history(reader, layout, Source::class_log);
    check(!reversed && reversed.error().id == Error::source_conflict);
    next = 1;
    changing = true;
    auto race = history(reader, layout, Source::class_log);
    check(!race && race.error().id == Error::source_conflict);
    changing = false;
    truncated = true;
    auto short_record = history(reader, layout, Source::class_log);
    check(!short_record && short_record.error().id == Error::read_partial);
    truncated = false;
    next = 2;
    check(!history(reader, layout, Source::class_log));
    log = 0;
    auto missing = history(reader, layout, Source::class_log);
    check(!missing && missing.error().id == Error::feature_unavailable);
}

void native() {
    Inventory inventory;
    inventory.modules.push_back({0x10000, 4096, L"C:\\test\\debugger.dll"});
    inventory.regions.push_back(
        {0x10000, 4096, PAGE_EXECUTE_READ, MEM_IMAGE, L"C:\\test\\debugger.dll", 0x10000});
    inventory.regions.push_back(
        {0x20000, 4096, PAGE_EXECUTE_READ, MEM_PRIVATE, std::nullopt, 0x20000});
    Environment environment{};
    environment.callbacks = {0x10008, 0x20008, 0x30008, 0x10008};
    const Result<std::vector<Environment>> environments = std::vector{environment};
    auto observations = native_evidence(inventory, environments, {});
    check(observations && observations->size() == 5);
    check(observations->at(1).callback_index == 0u && observations->at(4).callback_index == 3u);
    check(observations->at(1).backing == Backing::verified_image &&
          observations->at(1).module == Address{0x10000});
    check(observations->at(2).backing == Backing::private_executable);
    check(observations->at(3).backing == Backing::unresolved);
    inventory.regions.front().mapped_file = L"C:\\other\\debugger.dll";
    auto mismatch = native_evidence(inventory, environments, {});
    check(mismatch && mismatch->at(1).backing == Backing::unresolved);
    inventory.regions.back().base = 0x10000;
    check(!native_evidence(inventory, environments, {}));
}
}
int main() {
    logs();
    native();
}
