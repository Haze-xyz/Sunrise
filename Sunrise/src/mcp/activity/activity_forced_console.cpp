#include "activity_forced_console.h"

#include <array>

#include "../console/registry/console_registry.h"
#include "../../state/activity/forced/activity_forced_destination.h"

namespace sunrise::state::activity::forced::console {
namespace {

namespace entry = core::console;
namespace registry = core::console::registry;

/** @return The stored destination name, borrowing the caller's own copy. */
[[nodiscard]] std::string_view name_of(const ForcedDestination& value) noexcept {
    return {value.packageName.data(), value.packageNameLength};
}

/** @return The text an argument or written value carries. */
[[nodiscard]] std::string_view text_of(const entry::Value& value) noexcept {
    return {value.text.data(), value.textLength};
}

/**
 * Stores a destination name into a selection.
 * @return False when the name is longer than a selection can carry.
 */
[[nodiscard]] bool set_name(ForcedDestination& value, std::string_view name) noexcept {
    if (name.size() > value.packageName.size()) {
        return false;
    }
    value.packageName = {};
    for (std::size_t index = 0; index < name.size(); ++index) {
        value.packageName[index] = name[index];
    }
    value.packageNameLength = static_cast<std::uint8_t>(name.size());
    return true;
}

/** @return What `publish` refusing a selection means to a caller. */
[[nodiscard]] entry::Status published(bool accepted) noexcept {
    // The parser already checked every declared bound, so a refusal here is the state layer
    // finding the selection unusable as a whole rather than one argument being wrong.
    return accepted ? entry::Status::ok : entry::Status::refused;
}

[[nodiscard]] bool read_enabled(entry::Value& output) noexcept {
    ForcedDestination current{};
    snapshot(current);
    output = entry::Value{};
    output.type = entry::Type::boolean;
    output.boolean = current.enabled;
    return true;
}

[[nodiscard]] entry::Status write_enabled(const entry::Value& value) noexcept {
    ForcedDestination current{};
    snapshot(current);
    current.enabled = value.boolean;
    return published(publish(current));
}

[[nodiscard]] bool read_destination(entry::Value& output) noexcept {
    ForcedDestination current{};
    snapshot(current);
    output = entry::Value{};
    output.type = entry::Type::text;
    entry::store_text(name_of(current), output.text, output.textLength);
    return true;
}

[[nodiscard]] entry::Status write_destination(const entry::Value& value) noexcept {
    ForcedDestination current{};
    snapshot(current);
    if (!set_name(current, text_of(value))) {
        return entry::Status::outOfRange;
    }
    return published(publish(current));
}

[[nodiscard]] bool read_bubble(entry::Value& output) noexcept {
    ForcedDestination current{};
    snapshot(current);
    output = entry::Value{};
    output.type = entry::Type::integer;
    output.integer = static_cast<std::int64_t>(current.bubble);
    return true;
}

/** Writing a bubble is what declares one, so the flag follows the value rather than lagging it. */
[[nodiscard]] entry::Status write_bubble(const entry::Value& value) noexcept {
    ForcedDestination current{};
    snapshot(current);
    current.bubble = static_cast<std::uint8_t>(value.integer);
    current.hasBubble = true;
    return published(publish(current));
}

[[nodiscard]] bool read_slice_set(entry::Value& output) noexcept {
    ForcedDestination current{};
    snapshot(current);
    output = entry::Value{};
    output.type = entry::Type::integer;
    output.integer = static_cast<std::int64_t>(current.sliceSet);
    return true;
}

[[nodiscard]] entry::Status write_slice_set(const entry::Value& value) noexcept {
    ForcedDestination current{};
    snapshot(current);
    current.sliceSet = static_cast<std::uint16_t>(value.integer);
    current.hasSliceSet = true;
    return published(publish(current));
}

/** Drops the override so the client's own selection stands again. */
void run_clear(std::span<const entry::Value>, entry::Result& output) noexcept {
    forced::clear();
    output.status = entry::Status::ok;
    entry::set_summary(output, "The client's own selection stands again.");
}

/**
 * Names a destination and a bubble, and turns the override on, as one change.
 *
 * Setting the three variables one at a time would publish three times and leave the selection
 * half-named in between, which a client arriving at that moment would act on.
 */
void run_goto(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    ForcedDestination current{};
    snapshot(current);
    if (!set_name(current, text_of(arguments[0]))) {
        output.status = entry::Status::outOfRange;
        entry::set_summary(output, "That destination name is too long to carry.");
        return;
    }
    current.bubble = static_cast<std::uint8_t>(arguments[1].integer);
    current.hasBubble = true;
    // The slice set is named here rather than left to whatever a previous write happened to store.
    // `active` requires all three, and `publish` only checks `storable`, which accepts a partial
    // selection on purpose so the panel can fill one field at a time — so a goto that skipped this
    // stored a selection `apply` would refuse for the rest of the session while reporting ok. That
    // is what "activity.goto answers ok and nothing happens in game" was.
    current.sliceSet = static_cast<std::uint16_t>(arguments[2].integer);
    current.hasSliceSet = true;
    current.enabled = true;

    output.status = published(publish(current));
    if (output.status != entry::Status::ok) {
        entry::set_summary(output, "The selection was refused as a whole.");
        return;
    }
    // Checked rather than assumed: the three writes above are what `active` asks for today, and a
    // caller that is told the override is armed has to be able to rely on it having been armed.
    // Should the completeness rule ever gain a field this does not set, this says so instead of
    // going quiet again.
    if (!override_active()) {
        output.status = entry::Status::failed;
        entry::set_summary(output,
                           "The selection stored but is still not complete enough to replace a "
                           "client's, so it would change nothing.");
        return;
    }
    entry::set_summary(output,
                       "The override now names this destination. It replaces the next destination "
                       "the client asks for; it does not travel on its own.");
    static_cast<void>(entry::add_row(output, "activity.destination", arguments[0]));
    static_cast<void>(entry::add_row(output, "activity.bubble", arguments[1]));
    static_cast<void>(entry::add_row(output, "activity.slice_set", arguments[2]));
}

constexpr std::array<registry::Argument, 3> kGotoArguments{
    registry::Argument{.name = "destination",
                       .help = "Destination package name, without its scenario suffix.",
                       .type = entry::Type::text},
    registry::Argument{.name = "bubble",
                       .help = "Bubble ordinal inside that destination.",
                       .type = entry::Type::integer,
                       .minimum = 0.0,
                       .maximum = static_cast<double>(kMaximumBubble)},
    // Required, and not defaulted: a slice set belongs to the map, no value can be derived from a
    // package name, and a wrong one loads nothing. Asking for it is what keeps this command from
    // arming a selection that cannot work.
    registry::Argument{.name = "slice_set",
                       .help = "Slice-set index that destination loads. The settings file's "
                               "default_destination names one per destination.",
                       .type = entry::Type::integer,
                       .minimum = 0.0,
                       .maximum = static_cast<double>(kMaximumSliceSet)},
};

/** Builds one variable's descriptor. */
[[nodiscard]] registry::Descriptor variable(std::string_view name,
                                            std::string_view help,
                                            entry::Type type,
                                            registry::ReadCallback read,
                                            registry::WriteCallback write,
                                            double minimum = 0.0,
                                            double maximum = 0.0) noexcept {
    registry::Descriptor descriptor{};
    descriptor.name = name;
    descriptor.help = help;
    descriptor.kind = registry::Kind::variable;
    descriptor.type = type;
    descriptor.minimum = minimum;
    descriptor.maximum = maximum;
    descriptor.read = read;
    descriptor.write = write;
    return descriptor;
}

} // namespace

/** Publishes the forced destination as console entries. */
bool initialize() noexcept {
    registry::Descriptor clearEntry{};
    clearEntry.name = "activity.clear";
    clearEntry.help = "Drops the override so the client's own destination stands.";
    clearEntry.kind = registry::Kind::command;
    clearEntry.invoke = &run_clear;

    registry::Descriptor gotoEntry{};
    gotoEntry.name = "activity.goto";
    gotoEntry.help =
        "Names a destination, bubble and slice set and turns the override on, as one change. It "
        "replaces the destination a client asks for next; it does not travel on its own.";
    gotoEntry.kind = registry::Kind::command;
    gotoEntry.arguments = kGotoArguments;
    gotoEntry.invoke = &run_goto;

    const std::array entries{
        variable("activity.enabled",
                 "Whether the override replaces the destination a client asks for.",
                 entry::Type::boolean,
                 &read_enabled,
                 &write_enabled),
        variable("activity.destination",
                 "Destination package name the override names.",
                 entry::Type::text,
                 &read_destination,
                 &write_destination),
        variable("activity.bubble",
                 "Bubble ordinal the override arrives in.",
                 entry::Type::integer,
                 &read_bubble,
                 &write_bubble,
                 0.0,
                 static_cast<double>(kMaximumBubble)),
        variable("activity.slice_set",
                 "Slice-set index the override loads.",
                 entry::Type::integer,
                 &read_slice_set,
                 &write_slice_set,
                 0.0,
                 static_cast<double>(kMaximumSliceSet)),
        clearEntry,
        gotoEntry,
    };
    return registry::register_entries(entries) == registry::RegistrationResult::registered;
}

/** Removes the forced destination entries. */
void shutdown() noexcept {
    static_cast<void>(registry::unregister_prefix(kPrefix));
}

} // namespace sunrise::state::activity::forced::console
