#include "player_console.h"

#include <array>
#include <cstdio>
#include <span>

#include "../../console/registry/console_registry.h"
#include "../../../client/player/player_position.h"
#include "../../../client/player/player_settings_store.h"

namespace sunrise::client::player::console {
namespace {

namespace entry = core::console;
namespace registry = core::console::registry;

/** Reads whether ammunition is unlimited. */
[[nodiscard]] bool read_infinite_ammo(entry::Value& output) noexcept {
    output = entry::Value{};
    output.type = entry::Type::boolean;
    output.boolean = get().infiniteAmmoEnabled;
    return true;
}

/**
 * Writes whether ammunition is unlimited.
 *
 * The whole set is published back because that is the only interface the module offers. Nothing
 * can interleave: console handlers and the pages both run on the thread that draws.
 */
[[nodiscard]] entry::Status write_infinite_ammo(const entry::Value& value) noexcept {
    Settings settings = get();
    settings.infiniteAmmoEnabled = value.boolean;
    return publish(settings) ? entry::Status::ok : entry::Status::failed;
}

/** @param value World coordinate to wrap. @return It as a console value. */
[[nodiscard]] entry::Value real_value(float value) noexcept {
    entry::Value wrapped{};
    wrapped.type = entry::Type::real;
    wrapped.real = static_cast<double>(value);
    return wrapped;
}

/** @param present Whether a player was seen. @return It as a console value. */
[[nodiscard]] entry::Value boolean_value(bool present) noexcept {
    entry::Value wrapped{};
    wrapped.type = entry::Type::boolean;
    wrapped.boolean = present;
    return wrapped;
}

/**
 * Reports where the local player is standing.
 *
 * The position is already published for the HUD to draw; this is the same reading in rows, which
 * is what a caller driving the console over the endpoint can act on. Without it the only witness
 * that a held key moved anything is a human looking at the screen, and this project cannot use one.
 *
 * `present` is reported as its own row rather than folded into a refusal, because "no player" is a
 * true answer about the game's state — in orbit there is no body to stand anywhere — and a caller
 * comparing two readings has to be able to tell that apart from a reading that failed.
 */
void run_position(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    static_cast<void>(arguments);
    const position::Snapshot snapshot = position::snapshot();
    static_cast<void>(entry::add_row(output, "present", boolean_value(snapshot.present)));
    if (!snapshot.present) {
        entry::set_summary(output,
                           "No local player has been seen, so there is no position to report. "
                           "Orbit and a load in progress both look like this.");
        output.status = entry::Status::ok;
        return;
    }
    static_cast<void>(entry::add_row(output, "x", real_value(snapshot.position[0])));
    static_cast<void>(entry::add_row(output, "y", real_value(snapshot.position[1])));
    static_cast<void>(entry::add_row(output, "z", real_value(snapshot.position[2])));
    std::array<char, entry::kHelpCapacity> line{};
    const int written = std::snprintf(line.data(),
                                      line.size(),
                                      "The player is at %.2f, %.2f, %.2f.",
                                      static_cast<double>(snapshot.position[0]),
                                      static_cast<double>(snapshot.position[1]),
                                      static_cast<double>(snapshot.position[2]));
    if (written > 0) {
        entry::set_summary(output, {line.data(), static_cast<std::size_t>(written)});
    }
    output.status = entry::Status::ok;
}

} // namespace

/** Publishes the player settings as console variables. */
bool initialize() noexcept {
    registry::Descriptor ammo{};
    ammo.name = "player.infinite_ammo";
    ammo.help = "Whether magazines stop consuming ammunition.";
    ammo.kind = registry::Kind::variable;
    ammo.type = entry::Type::boolean;
    ammo.read = &read_infinite_ammo;
    ammo.write = &write_infinite_ammo;

    registry::Descriptor where{};
    where.name = "player.position";
    where.help = "Reports where the local player is standing, in world units. Says so instead when "
                 "there is no player to read: orbit and a load in progress both look like that.";
    where.kind = registry::Kind::command;
    where.invoke = &run_position;

    const std::array entries{ammo, where};
    return registry::register_entries(entries) == registry::RegistrationResult::registered;
}

/** Removes the player entries. */
void shutdown() noexcept {
    static_cast<void>(registry::unregister_prefix(kPrefix));
}

} // namespace sunrise::client::player::console
