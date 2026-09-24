#include "mcp_runtime.h"

#include <atomic>

#include "../core/logging/log.h"
#include "activity/activity_forced_console.h"
#include "character/character_console.h"
#include "client/input/forced_keys.h"
#include "client/input/polled_input_console.h"
#include "client/memory/memory_console.h"
#include "client/movement/movement_console.h"
#include "client/player/player_console.h"
#include "console/overlay/console_overlay.h"
#include "console/queue/drain_gate.h"
#include "console/queue/console_queue.h"
#include "endpoint/console_endpoint.h"
#include "log/log_console.h"
#include "settings/mcp_settings.h"

namespace sunrise::mcp {
namespace {

/** Set once everything is published, so the per-frame calls do nothing before or after. */
std::atomic_bool g_active{false};
/** One drainer at a time: `present()` can run on more than one thread. See `DrainGate`. */
DrainGate g_drain;

/** Removes every console module, newest first. Each shutdown is a no-op when never initialized. */
void shutdown_modules() noexcept {
    client::memory::console::shutdown();
    client::hooks::polled_input::console::shutdown();
    client::player::console::shutdown();
    client::movement::console::shutdown();
    server::character::console::shutdown();
    state::activity::forced::console::shutdown();
    core::console::overlay::shutdown();
    core::log::console::shutdown();
}

} // namespace

bool initialize(void* module) noexcept {
    // Absent or invalid leaves the defaults, endpoint off, and the load has already said why.
    static_cast<void>(settings::load(module));
    // The order is the one these ran in when they were spread across Core, State, Server and
    // Client: Core's entries first, then the State and Server ones, then Client's, whose stores
    // are loaded by now so a first read answers with the saved value.
    if (!core::log::console::initialize() || !core::console::overlay::initialize()
        || !state::activity::forced::console::initialize()
        || !server::character::console::initialize() || !client::movement::console::initialize()
        || !client::player::console::initialize()
        || !client::hooks::polled_input::console::initialize()
        || !client::memory::console::initialize()) {
        shutdown_modules();
        return false;
    }
    // Off unless mcp.json asks for it, and a disabled endpoint reports success without binding,
    // so this only speaks up about a port it was actually told to take.
    if (!server::console_endpoint::initialize()) {
        core::log::write(core::log::Channel::server,
                         core::log::Level::warn,
                         "ev=console_endpoint stage=listen result=fail");
    }
    g_active.store(true, std::memory_order_release);
    return true;
}

void shutdown() noexcept {
    g_active.store(false, std::memory_order_release);
    server::console_endpoint::shutdown();
    // A key held for the game must not outlive the console that held it.
    client::hooks::polled_input::forced::release_all();
    shutdown_modules();
}

void on_frame() noexcept {
    if (g_active.load(std::memory_order_acquire)) {
        static_cast<void>(g_drain.run_exclusive(
            [] { static_cast<void>(core::console::queue::drain(&core::console::overlay::on_result)); }));
    }
}

void service(std::uint64_t now) noexcept {
    if (g_active.load(std::memory_order_acquire)) {
        server::console_endpoint::service(now);
    }
}

} // namespace sunrise::mcp
