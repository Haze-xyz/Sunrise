#pragma once

#include <cstdint>

/**
 * The MCP layer's single entry point: the console, its loopback endpoint, and the console modules
 * that reach the game (`mem.*`, `character.*`, `input.*`, `log.*`, …).
 *
 * Upstream calls these four functions and nothing else of this layer, which is what keeps the layer
 * a folder of its own. Where each call sits, and why there, is in `src/mcp/README.md`.
 */
namespace sunrise::mcp {

/**
 * Reads `mcp.json`, publishes every console entry and the Insert-menu page, and binds the endpoint
 * when `mcp.json` enables it. Called once, after Client, so every store and hook it reads is up.
 * @param module This DLL's module handle.
 * @return False when a console module failed to publish; everything already published is removed.
 * A failure is the caller's to log and never a reason to fail Sunrise's own start.
 */
[[nodiscard]] bool initialize(void* module) noexcept;

/** Removes everything `initialize` put in place. Safe to call when it never ran or failed. */
void shutdown() noexcept;

/** Runs the console lines waiting in the queue. Render thread, once per presented frame. */
void on_frame() noexcept;

/**
 * Serves the endpoint's socket: accepts, reads requests, writes answers.
 * @param now Monotonic tick count. Server thread, once per server service slice.
 */
void service(std::uint64_t now) noexcept;

} // namespace sunrise::mcp
