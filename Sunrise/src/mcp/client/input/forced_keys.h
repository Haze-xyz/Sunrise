#pragma once

#include <cstdint>

/**
 * Keys reported held to game code on the console's behalf.
 *
 * Upstream's own `hold_key` reports a single key, which is all its teleport needs; a skate needs
 * forward, jump and strike reported together, so the console keeps a set of its own. Upstream's
 * `GetKeyState` detour asks `is_held` for every game read (the one line this layer adds to
 * `polled_input_replacements.cpp`), after its own open-menu release, so a held key never leaks
 * through an open menu.
 */
namespace sunrise::client::hooks::polled_input::forced {

/** Reports one more key held. Codes above 255 are ignored: `GetKeyState` has no such key. */
void hold(std::uint32_t virtualKey) noexcept;

/** Stops reporting one key held. */
void release(std::uint32_t virtualKey) noexcept;

/** Stops reporting every key held. */
void release_all() noexcept;

/** @return True while this key is being reported held. False for any code outside 0-255. */
[[nodiscard]] bool is_held(int virtualKey) noexcept;

} // namespace sunrise::client::hooks::polled_input::forced
