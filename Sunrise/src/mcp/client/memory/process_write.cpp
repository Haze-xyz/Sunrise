#include <Windows.h>

#include <cstring>

#include "process_write.h"

namespace sunrise::client::memory {

bool write_current_process(std::uintptr_t address, std::span<const std::byte> input) noexcept {
    if (address == 0 || input.empty()) {
        return false;
    }
    SIZE_T copied = 0;
    void* destination = nullptr;
    static_assert(sizeof destination == sizeof address);
    // Copy every address bit without an implementation-defined integer conversion.
    std::memcpy(&destination, &address, sizeof destination);
    return WriteProcessMemory(GetCurrentProcess(), destination, input.data(), input.size(), &copied)
               != FALSE
           && copied == input.size();
}

} // namespace sunrise::client::memory
