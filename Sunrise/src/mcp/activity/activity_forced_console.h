#pragma once

#include <string_view>

namespace sunrise::state::activity::forced::console {

/** Name prefix these entries carry, which is also what releases them. */
inline constexpr std::string_view kPrefix = "activity.";

/**
 * Publishes the forced destination as console entries.
 *
 * Unlike the settings mirrors, these reach state a session depends on: the selection they change
 * is what replaces the destination a client asked for. The state layer checks every field against
 * its wire range and may decline, which the console reports rather than swallows.
 *
 * @return True when every entry was published.
 */
[[nodiscard]] bool initialize() noexcept;

/** Removes the forced destination entries. */
void shutdown() noexcept;

} // namespace sunrise::state::activity::forced::console
