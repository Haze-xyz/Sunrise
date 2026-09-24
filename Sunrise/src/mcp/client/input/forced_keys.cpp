#include <array>
#include <atomic>
#include <cstddef>

#include "forced_keys.h"

namespace sunrise::client::hooks::polled_input::forced {
namespace {

/** One bit per virtual-key code: four words cover the 256 codes `GetKeyState` accepts. */
constexpr std::size_t kWords = 4;
std::array<std::atomic_uint64_t, kWords> g_keys{};

[[nodiscard]] constexpr std::uint64_t bit_of(std::size_t index) noexcept {
    return std::uint64_t{1} << (index % 64);
}

} // namespace

void hold(std::uint32_t virtualKey) noexcept {
    if (virtualKey > 255) {
        return;
    }
    g_keys[virtualKey / 64].fetch_or(bit_of(virtualKey), std::memory_order_relaxed);
}

void release(std::uint32_t virtualKey) noexcept {
    if (virtualKey > 255) {
        return;
    }
    g_keys[virtualKey / 64].fetch_and(~bit_of(virtualKey), std::memory_order_relaxed);
}

void release_all() noexcept {
    for (std::atomic_uint64_t& word : g_keys) {
        word.store(0, std::memory_order_relaxed);
    }
}

bool is_held(int virtualKey) noexcept {
    if (virtualKey < 0 || virtualKey > 255) {
        return false;
    }
    const auto index = static_cast<std::size_t>(virtualKey);
    return (g_keys[index / 64].load(std::memory_order_relaxed) & bit_of(index)) != 0;
}

} // namespace sunrise::client::hooks::polled_input::forced
