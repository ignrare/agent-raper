#pragma once
#include "memory_internal.hpp"
#include <source_location>

namespace fixture {
using namespace agent_raper;
void check(bool value, std::source_location location = std::source_location::current());
struct Layout {
    volatile LONG command;
    volatile LONG state;
    Address base;
    Address image;
    DWORD page;
};
struct Unmap {
    void operator()(Layout *view) const noexcept {
        UnmapViewOfFile(view);
    }
};
using View = std::unique_ptr<Layout, Unmap>;
int child(const wchar_t *name);

class Target {
    OwnedHandle mapping;
    View view;
    OwnedHandle process;

  public:
    Target();
    ~Target();
    const Layout &layout() const {
        return *view;
    }
    ProcessAccess access() const;
    void protect();
    void stop();
};
}
