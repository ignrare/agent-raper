#include "image.hpp"
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <source_location>

namespace {
using namespace agent_raper;
using namespace agent_raper::hotspot;
constexpr Address base = 0x10000;
constexpr Table table{base + 512, {{0, 8, 16, 24, 32, 40}, 48}};

void check(bool value, std::source_location source = std::source_location::current()) {
    if (!value) {
        std::cerr << "HotSpot test failed at line " << source.line() << '\n';
        std::exit(EXIT_FAILURE);
    }
}

struct Fixture {
    std::vector<std::byte> bytes = std::vector<std::byte>(4096);
    Fixture() {
        text(16, "Klass");
        text(32, "_name");
        text(48, "Symbol*");
        text(64, "oopDesc");
        text(80, "_mark");
        text(96, "markWord");
        entry(0, 16, 32, 48, 8);
        entry(1, 64, 80, 96, 0);
    }
    void text(std::size_t offset, std::string_view value) {
        std::memcpy(bytes.data() + offset, value.data(), value.size());
    }
    void entry(std::size_t index, Address owner, Address name, Address type, Address offset) {
        const std::array<Address, 6> row{base + owner, base + name, base + type, 0, offset, 0};
        std::memcpy(bytes.data() + 512 + index * 48, row.data(), sizeof(row));
    }
    Image image() {
        return Image(Module{base, bytes.size(), std::nullopt},
                     [this](Range range) -> Result<std::vector<std::byte>> {
                         check(range.address == base && range.length == bytes.size());
                         return bytes;
                     });
    }
    Result<Fields> read(Table layout = table) {
        auto source = image();
        return decode(source, layout, {});
    }
};

void malformed() {
    Fixture fixture;
    auto valid = fixture.read();
    check(valid && valid->size() == 2 && valid->at({"Klass", "_name"}).location == 8);
    auto missing = fixture.image();
    check(!exports(missing));
    Table broken = table;
    broken.layout.offsets[1] = 0;
    check(!fixture.read(broken));
    broken = table;
    broken.address = UINTPTR_MAX - 7;
    check(!fixture.read(broken));
    fixture.entry(2, 16, 32, 48, 24);
    auto conflict = fixture.read();
    check(!conflict && conflict.error().id == Error::source_conflict);
    fixture.bytes.resize(512 + 2 * 48 + 16);
    check(!fixture.read());
    Fixture outside;
    outside.entry(1, 4096, 80, 96, 0);
    check(!outside.read());
    Fixture empty;
    empty.bytes.assign(4096, std::byte{});
    auto no_fields = empty.read();
    check(!no_fields && no_fields.error().id == Error::feature_unavailable);
    Fixture unterminated;
    unterminated.entry(1, 1024, 80, 96, 0);
    std::fill_n(unterminated.bytes.begin() + 1024, 512, std::byte{65});
    check(!unterminated.read());
}

void gates() {
    check(family_for(8, IMAGE_FILE_MACHINE_AMD64) == Family::jdk8);
    check(family_for(17, IMAGE_FILE_MACHINE_AMD64) == Family::jdk17);
    check(family_for(21, IMAGE_FILE_MACHINE_AMD64) == Family::jdk21);
    check(!family_for(11, IMAGE_FILE_MACHINE_AMD64));
    check(family_for(25, IMAGE_FILE_MACHINE_AMD64) == Family::jdk25);
    check(!family_for(26, IMAGE_FILE_MACHINE_AMD64));
    check(!family_for(25, IMAGE_FILE_MACHINE_I386));
    check(!family_for(21, IMAGE_FILE_MACHINE_I386));
    Profile profile{};
    profile.runtime.family = Family::jdk17;
    check(!profile.supports(Capability::symbol_length));
    profile.fields.emplace(std::make_pair("Symbol", "_length"), Field{"u2", false, 0, base});
    check(profile.supports(Capability::symbol_length));
    profile.runtime.family = Family::jdk8;
    check(!profile.supports(Capability::symbol_length));
}
}

int main() {
    malformed();
    gates();
}
