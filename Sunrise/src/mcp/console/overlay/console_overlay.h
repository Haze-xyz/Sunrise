#pragma once

#include <cstdint>

#include "../definition.h"

namespace sunrise::core::console::overlay {

/**
 * Publishes the console's own entries and its "Console" page in the Insert menu.
 * @return True when both are in place; on false neither is.
 */
[[nodiscard]] bool initialize() noexcept;

/**
 * Prints one drained result into the page's scrollback.
 *
 * The drain runs every frame from `mcp::on_frame`, whether or not the menu is open: work reaches
 * the queue from callers that are not the reader, and those must not wait for someone to open it.
 * Render thread only, which is also the thread the page draws on.
 */
void on_result(std::uint64_t ticket, const Result& result) noexcept;

/** Removes the page and the console's entries. */
void shutdown() noexcept;

} // namespace sunrise::core::console::overlay
