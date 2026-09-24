#pragma once

#include <string_view>

namespace sunrise::client::hooks::polled_input::console {

/** Name prefix these entries carry, which is also what releases them. */
inline constexpr std::string_view kPrefix = "input.";

/**
 * Publishes the forced-key controls as console commands.
 * @return True when every entry registered.
 */
[[nodiscard]] bool initialize() noexcept;

/** Removes the input entries. */
void shutdown() noexcept;

} // namespace sunrise::client::hooks::polled_input::console
