#pragma once

#include <string_view>

namespace sunrise::client::memory::console {

/** Name prefix these entries carry, which is also what releases them. */
inline constexpr std::string_view kPrefix = "mem.";

/**
 * Publishes the memory primitives as console commands.
 *
 * Until these exist the registry publishes nothing but settings, so an agent driving the console
 * can change what the game does but cannot read a byte of what it is. These nine are what turn
 * `console_run` into a place an investigation happens rather than a place a switch is flipped:
 * where the image sits, what is at an address, where a signature sits in code, where one sits in
 * data and where one sits in the living heap, where a RIP-relative operand points — and, once a
 * hypothesis is formed, a bounded store that turns it into something the screen can confirm or
 * refute.
 *
 * The last two answer the question none of the others can. Every one of them needs a value already
 * known — an address, a signature, a byte run — and the ordinary first move of reverse engineering
 * is the opposite: photograph the memory, let the state change, and keep only what moved.
 * `mem.watch` takes the photograph and `mem.changed` compares against it, at two granularities, so
 * a field nobody knew to look for can be found by watching it move.
 *
 * @return True when every entry registered.
 */
[[nodiscard]] bool initialize() noexcept;

/** Removes the memory entries. */
void shutdown() noexcept;

} // namespace sunrise::client::memory::console
