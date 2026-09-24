/**
 * Publishes the forced-key controls (`forced::hold`, `forced::release`, `forced::release_all`) as console
 * commands, so a caller that cannot press a physical key — the MCP driving this console through
 * `console_run` — reaches them the same way any other console entry is reached: through
 * `parse_line` and `queue::submit`, with the same status convention, and no transport of its own.
 *
 * Two states leave the forced-key field disconnected from the game:
 *
 * 1. The guards are not attached. They install when the graphics hooks activate, after these
 *    entries register (`mcp::initialize`, at the end of Sunrise's own start): 1.2 s later in the
 *    boot measured on 2026-09-24 (`ev=initialize result=ok` at t=437, `ev=polled_input
 *    stage=install` at t=1656). In that window a caller can reach `input.hold` before anything
 *    reads the field it writes.
 * 2. A Sunrise surface has the keyboard. `get_key_state` in polled_input_replacements.cpp answers
 *    "released" for every key the game asks about while one does, and it does that check before it
 *    ever asks `forced::is_held`.
 *
 * The hold refuses in both, changing nothing. A key reported held that the game cannot see is a
 * keystroke waiting to fire at a moment nobody chose: neither state clears the field on the way in
 * or on the way out, so the bit would simply become live later.
 *
 * The releases act in both, and report `ok`. The asymmetry is the point, not an oversight. Opening
 * a surface masks the field without clearing it — `apply_policy` flips one bool and the forced set
 * is untouched — so a key held before the surface opened springs back the instant it closes, and
 * `input.release_all` is the only thing in this process that can stop that. Refusing it in exactly
 * the state a reader reaches for it would leave no way out. A clear is idempotent and its
 * post-condition holds whether or not anyone can currently read the field, so there is no state a
 * release can corrupt; the summary and the `field_live` row say what the game is reading instead of
 * the status declining to act. In the unattached state a release is likewise harmless, and strictly
 * reduces the chance of a stale bit springing live when the guards do attach.
 *
 * **A hold typed at the on-screen console prompt is always refused, by construction.** The prompt
 * is a page of the Insert menu, so a line submitted there is drained by `mcp::on_frame` in the same
 * `present()` call, right after the page drew it, while the menu is still open: `visible` cannot be
 * false for anything typed there. Holds therefore come from the endpoint, with no surface
 * open; the prompt is where the releases and the reported state are useful. That is a real
 * narrowing of what the prompt can do, and it is written out here because "refused while the
 * interface is open" does not read like "unusable from the console at all".
 */

#include "polled_input_console.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "../../console/registry/console_registry.h"
#include "../../../core/ui/runtime/ui_visibility_runtime.h"
#include "../../../client/hooks/polled_input/runtime.h"
#include "forced_keys.h"

namespace sunrise::client::hooks::polled_input::console {
namespace {

namespace entry = core::console;
namespace registry = core::console::registry;

/** Highest virtual-key code `GetKeyState` accepts, and so the widest this can force. */
inline constexpr double kHighestVirtualKey = 255.0;

/** The one argument both hold and release take. */
constexpr std::array<registry::Argument, 1> kKeyArgument{registry::Argument{
    "key", "Windows virtual-key code.", entry::Type::integer, 0.0, kHighestVirtualKey, {}}};

/** What stands between the forced-key field and the game, if anything. */
enum class FieldState : std::uint8_t {
    /** The field is live: what it says is what game code reads. */
    live,
    /** The polled guards are not attached, so nothing reads the field at all. */
    unattached,
    /** A Sunrise surface has the keyboard, so the game is told every key is released. */
    interfaceOpen,
};

/**
 * Reports whether the forced-key field currently reaches the game.
 *
 * Asked of the same predicate the renderer publishes to `apply_visibility` rather than of the copy
 * that predicate wrote, so the two cannot disagree and this never lags a frame behind it.
 *
 * @return What stands between the field and the game.
 */
[[nodiscard]] FieldState field_state() noexcept {
    if (!polled_input::is_installed()) {
        return FieldState::unattached;
    }
    if (core::ui::runtime::snapshot().visible) {
        return FieldState::interfaceOpen;
    }
    return FieldState::live;
}

/**
 * The clause a release's summary carries after what it did.
 *
 * A release always acts, so what changes between the three states is not the outcome but what the
 * game is reading meanwhile, which is what this says.
 *
 * @param state What stands between the field and the game.
 * @return The clause, carrying its own leading space, or empty while the field is live.
 */
[[nodiscard]] std::string_view release_note(FieldState state) noexcept {
    switch (state) {
    case FieldState::unattached:
        return " The polled key guards are not attached, so nothing was reading the field.";
    case FieldState::interfaceOpen:
        return " A Sunrise surface has the keyboard, so the game already reads every key as "
               "released.";
    case FieldState::live:
        break;
    }
    return {};
}

/**
 * Sets a summary built from what the call did and an optional clause about the field's state.
 *
 * Joined here rather than written out as one literal per state: what the call did is the same
 * sentence in all three, and only the clause after it changes, so pairing them is what stops six
 * literals drifting apart.
 *
 * @param output Result to fill.
 * @param sentence What the call did.
 * @param note State clause, already carrying its leading space, or empty.
 */
void set_two_part_summary(entry::Result& output,
                          std::string_view sentence,
                          std::string_view note) noexcept {
    std::array<char, entry::kHelpCapacity> line{};
    std::size_t length = 0;
    for (const std::string_view part : {sentence, note}) {
        for (const char character : part) {
            if (length + 1 < line.size()) {
                line[length] = character;
                ++length;
            }
        }
    }
    entry::set_summary(output, std::string_view{line.data(), length});
}

/** @param value Boolean to carry. @return It as a console value. */
[[nodiscard]] entry::Value boolean_value(bool value) noexcept {
    entry::Value carried{};
    carried.type = entry::Type::boolean;
    carried.boolean = value;
    return carried;
}

/** @param value Integer to carry. @return It as a console value. */
[[nodiscard]] entry::Value integer_value(std::int64_t value) noexcept {
    entry::Value carried{};
    carried.type = entry::Type::integer;
    carried.integer = value;
    return carried;
}

/**
 * Reports one key held to the game until it is released.
 *
 * The hold outlives this call on purpose: the game reads its actions by scanning the key table
 * once a frame, so a press that ended inside this handler would never be seen.
 */
void run_hold(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    const FieldState state = field_state();
    static_cast<void>(entry::add_row(output, "key", integer_value(arguments[0].integer)));
    static_cast<void>(
        entry::add_row(output, "field_live", boolean_value(state == FieldState::live)));
    if (state != FieldState::live) {
        static_cast<void>(entry::add_row(output, "held", boolean_value(false)));
        entry::set_summary(output,
                           state == FieldState::unattached
                               ? "The polled key guards are not attached, so nothing would read "
                                 "this key. Nothing was held."
                               : "A Sunrise surface has the keyboard, so the game is told every "
                                 "key is released. Nothing was held: the key would only fire when "
                                 "the surface closed.");
        output.status = entry::Status::refused;
        return;
    }
    forced::hold(static_cast<std::uint32_t>(arguments[0].integer));
    static_cast<void>(entry::add_row(output, "held", boolean_value(true)));
    entry::set_summary(output, "The key is reported held to the game until it is released.");
    output.status = entry::Status::ok;
}

/** Stops reporting one key held. Acts whatever the field's state; see this file's header. */
void run_release(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    const FieldState state = field_state();
    forced::release(static_cast<std::uint32_t>(arguments[0].integer));
    static_cast<void>(entry::add_row(output, "key", integer_value(arguments[0].integer)));
    static_cast<void>(
        entry::add_row(output, "field_live", boolean_value(state == FieldState::live)));
    static_cast<void>(entry::add_row(output, "released", boolean_value(true)));
    set_two_part_summary(output, "The key is no longer reported held.", release_note(state));
    output.status = entry::Status::ok;
}

/** Stops reporting every key held. Acts whatever the field's state; see this file's header. */
void run_release_all(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    static_cast<void>(arguments);
    const FieldState state = field_state();
    forced::release_all();
    static_cast<void>(
        entry::add_row(output, "field_live", boolean_value(state == FieldState::live)));
    static_cast<void>(entry::add_row(output, "released_all", boolean_value(true)));
    set_two_part_summary(output, "Every forced key was released.", release_note(state));
    output.status = entry::Status::ok;
}

} // namespace

/** Publishes the forced-key controls as console commands. */
bool initialize() noexcept {
    registry::Descriptor hold{};
    hold.name = "input.hold";
    hold.help = "Reports a key held to the game until it is released. Several may be held at once. "
                "Refused, changing nothing, while the guards are unattached or a Sunrise surface "
                "has the keyboard.";
    hold.kind = registry::Kind::command;
    hold.arguments = kKeyArgument;
    hold.invoke = &run_hold;

    registry::Descriptor release{};
    release.name = "input.release";
    release.help =
        "Stops reporting one key held, leaving any other held key alone. Always acts, so "
        "it clears a key the game cannot currently see.";
    release.kind = registry::Kind::command;
    release.arguments = kKeyArgument;
    release.invoke = &run_release;

    registry::Descriptor releaseAll{};
    releaseAll.name = "input.release_all";
    releaseAll.help = "Stops reporting every key held. Always acts: this is the way out of a key "
                      "left held while a Sunrise surface has the keyboard.";
    releaseAll.kind = registry::Kind::command;
    releaseAll.invoke = &run_release_all;

    const std::array entries{hold, release, releaseAll};
    return registry::register_entries(entries) == registry::RegistrationResult::registered;
}

/** Removes the input entries. */
void shutdown() noexcept {
    static_cast<void>(registry::unregister_prefix(kPrefix));
}

} // namespace sunrise::client::hooks::polled_input::console
