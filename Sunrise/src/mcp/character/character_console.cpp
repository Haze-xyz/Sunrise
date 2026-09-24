/**
 * Publishes the account's character roster and its selection, so the one State field a player
 * moves with a mouse can also be moved by a caller driving the console.
 *
 * `character.select` calls `state::set_selected_character`, which is the same function the ws-504
 * handler calls and the only writer of that flag in the repository. It is not the whole of what
 * the ws-504 path does: that handler goes on to record the pick in its `Outcome`, which the BAP
 * body stages into a `queuez::SelectCharacter` and which
 * `server::bap::encrypted::push::snapshot::prepare_selection_move` turns into the Family-4 move
 * that reaches the Client. **This entry does not build that move.** What it changes is the account
 * State every later encode reads — and, since 2026-08-20, it also arms the deferred account
 * refresh a ws-504 arms for every peer that did not send it
 * (`server::bap::publish_local_account_mutation`). That refresh republishes the whole account
 * graph rather than the two-object Family-4 move, so the Client is told the selection moved by a
 * different shape of frame than the one a real 504 produces. Whether it acts on that in world is
 * an open question and this file does not claim an answer.
 *
 * *When* it is called therefore decides whether the Client ever learns of it, and that was
 * measured rather than reasoned about. Called while the character-select screen is up, nothing
 * reaches the Client: the screen does not move and the Client's own highlight handle, at image
 * base + `0x2F982E0`, still named the character it named before. Called before sign-in, it does
 * reach the Client, because `family4_snapshot_preparer` builds the first Family-4 image out of
 * `account_snapshot()` — a selection puts the picked key into account object A at +1832 *and*
 * appends the Family-4 character object for that character, which that same file omits entirely
 * when nothing is selected. Measured on Sunrise before 0.5.0 on all three classes, with the
 * character-select hold off: the Client left `character:signin` in 334 ms and reached orbit as
 * exactly the character named here, and no ws-504 was sent on any of those runs.
 *
 * Which of those two halves of the push the Client acts on is **not** established here; the
 * experiment moves both at once.
 *
 * That negative covers what leaves the server, and it was measured twice: at the held select
 * screen, and again in orbit, where moving the selection from the titan the Client had entered as
 * to the warlock added no queuez frame to the log and changed nothing on screen. It does not cover
 * what the pick means to the server, and that is where a late call is silent rather than idle.
 * Every *character-scoped* action the server prepares begins by finding the selected character:
 * equip and unequip (`state_account_runtime.cpp`), dismantle
 * (`state_account_dismantle_runtime.cpp`), socket plugs and item state
 * (`state_account_item_action_runtime.cpp`), the character half of collection acquisition
 * (`state_account_acquisition_runtime.cpp:52`). A pick after sign-in repoints all of them at once.
 * Not every action is character-scoped: `prepare_profile_item_acquisition`, in that same file,
 * resolves a profile bucket and never reads the flag. The banner and roster paths read it whenever
 * they next build a frame (`queuez_banner_push.cpp`, `queuez_deferred_push.cpp`,
 * `roster_snapshot.cpp`), so a push this call did not send can still carry the pick later. Those
 * consequences are read out of the code, not measured: reaching them needs a Client action, and
 * this console cannot make one.
 *
 * Two consequences follow, both read out of the code rather than measured. The first pick is
 * one-way: `set_selected_character` clears every flag and then sets one, and no other line in
 * the repository clears the last, so an account cannot be put back to the nothing-selected state it
 * boots in — a materially different first image, since the preparer leaves the Family-4 character
 * object out entirely when nothing is selected. `previous_index` reports that condition as -1
 * without being able to restore it, and nothing else in the process can either: it takes a
 * relaunch, which ends the run rather than undoing anything in it. And a pick that lands inside a
 * Client transaction breaks it: an equip, unequip or dismantle is prepared against a snapshot and
 * committed only if that character still compares equal under the State lock, and `same_loadout`
 * compares the selected flag, so a pick between the two makes the commit fail. The Client's own
 * action then silently does nothing while this call answered ok.
 *
 * A caller names a character by class rather than by key. Three reasons, in the order they
 * decided it. The intent is always "play the Warlock" and never "play 11433126862287667459", so
 * the class is the word a caller already has. The key is account data: `set_primary_soid`
 * generates the three keys from whatever key the Client presented, so a caller naming a key would
 * be naming a number that differs between accounts and that it could only have obtained by
 * reading the roster first — and one that does not hold still even for a single run, because that
 * same rebase runs at sign-in as `primarySoid + 1 + index`, leaving a key read at boot naming
 * nobody, or naming a different character, once the Client has signed in. A class and an index
 * survive that; a key does not. And the roster is right here: one snapshot resolves the name, so
 * spending a round trip to turn a legible name into an opaque one buys nothing. An index into
 * `character.list` is accepted beside the class name because an account may author two characters
 * of one class, and the index is the only name that stays unique when the class does not.
 *
 * The argument declares no choice list even though it accepts a closed set of words. A declared
 * choice is checked by the parser, before any handler runs, and a caller who mistyped would get a
 * bare `outOfRange` from the parser instead of a sentence naming the three classes and the roster
 * this account actually holds. `memory_probe.h` makes the same trade for the same reason. The
 * cost is that the on-screen console cannot complete the word, and that the check is this file's
 * to get right rather than the parser's.
 */

#include "character_console.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string_view>

#include "../console/registry/console_registry.h"
#include "../../state/account/account_state.h"
#include "../../state/runtime/runtime.h"
#include "../../server/bap/runtime.h"

namespace sunrise::server::character::console {
namespace {

namespace entry = core::console;
namespace registry = core::console::registry;

/** Characters one answer describes, which is every character an account can own. */
inline constexpr std::size_t kRosterCapacity = state::kCharacterCapacity;

/**
 * Digits an index token may carry.
 *
 * Every valid index is one digit, because the roster holds at most `kCharacterCapacity`
 * characters. Two are read anyway so that `03` and `10` reach this module's own refusal, which
 * names how many characters the account has, instead of being turned away as "not an index at
 * all" and sending the caller to look for a class named `10`.
 */
inline constexpr std::size_t kIndexTokenDigits = 2;

/** Row keys for each character's key in decimal, so no key has to be built at run time. */
constexpr std::array<std::string_view, kRosterCapacity> kSoidKeys{"soid_0", "soid_1", "soid_2"};
/** Row keys for each character's key in hex. */
constexpr std::array<std::string_view, kRosterCapacity> kSoidHexKeys{
    "soid_0_hex", "soid_1_hex", "soid_2_hex"};
/** Row keys for each character's class. */
constexpr std::array<std::string_view, kRosterCapacity> kClassKeys{"class_0", "class_1", "class_2"};
/** Row keys for the selection flag each character carries. */
constexpr std::array<std::string_view, kRosterCapacity> kSelectedKeys{
    "selected_0", "selected_1", "selected_2"};

/** Rows `character.list` spends before the roster: the count and the selected index. */
inline constexpr std::size_t kListHeaderRows = 2;
/** Rows one character costs: its key twice, its class and its flag. */
inline constexpr std::size_t kRowsPerCharacter = 4;
/** Rows `character.select` reports: the count, the two indices, the key twice, class and moved. */
inline constexpr std::size_t kSelectRows = 7;

// The whole roster has to fit one result, or the last character would be reported without the
// flag that says whether it is the selected one, which is the row the answer exists for.
static_assert(kListHeaderRows + (kRosterCapacity * kRowsPerCharacter) <= entry::kRowCapacity);
// A pick reports what it moved and what it moved from in the same answer, so both fit or neither
// is worth reading.
static_assert(kSelectRows <= entry::kRowCapacity);

/**
 * The one argument `character.select` takes.
 *
 * Text rather than an integer, because the ordinary line names a class. An index is a number a
 * caller may type into the same slot, and reading it out of the text is this file's job for the
 * reason the file comment gives.
 */
constexpr std::array<registry::Argument, 1> kSelectArguments{
    registry::Argument{"who",
                       "A class: titan, hunter or warlock, or an index in character.list when "
                       "two share a class. A pick can move between characters. Only a relaunch "
                       "returns the account to unselected.",
                       entry::Type::text,
                       0.0,
                       0.0,
                       {},
                       false}};

/** @param number Value to carry. @return An integer value. */
[[nodiscard]] entry::Value integer_value(std::int64_t number) noexcept {
    entry::Value value{};
    value.type = entry::Type::integer;
    value.integer = number;
    return value;
}

/** @param state Value to carry. @return A boolean value. */
[[nodiscard]] entry::Value boolean_value(bool state) noexcept {
    entry::Value value{};
    value.type = entry::Type::boolean;
    value.boolean = state;
    return value;
}

/** @param text Run to carry, truncated when it does not fit. @return A text value. */
[[nodiscard]] entry::Value text_value(std::string_view text) noexcept {
    entry::Value value{};
    value.type = entry::Type::text;
    entry::store_text(text, value.text, value.textLength);
    return value;
}

/**
 * Renders one number through `printf` into a text value.
 * @param format `printf` format producing one token.
 * @param number Value to render.
 * @return The rendered text, empty when it could not be produced.
 */
[[nodiscard]] entry::Value number_text(const char* format, std::uint64_t number) noexcept {
    // 20 digits is the widest an unsigned 64-bit decimal reaches, and its null makes 21. The
    // hex form this also renders is sixteen, so the decimal is what sizes the buffer.
    std::array<char, 21> digits{};
    const int written = std::snprintf(
        digits.data(), digits.size(), format, static_cast<unsigned long long>(number));
    if (written <= 0 || static_cast<std::size_t>(written) >= digits.size()) {
        return text_value("");
    }
    return text_value(std::string_view{digits.data(), static_cast<std::size_t>(written)});
}

/**
 * Adds both forms of one character key.
 *
 * Both are text, and the decimal one deliberately is not an integer row. A row's integer domain
 * is signed 64-bit while a character key uses the whole unsigned range — the keys this account
 * carries begin `0x9EAA…`, above `INT64_MAX` — so an integer row would report the key as a
 * negative number. Text carries every one of the twenty digits and says the same thing to a
 * reader and to a machine.
 *
 * @param output Result to append to.
 * @param key Row name for the decimal form.
 * @param hexKey Row name for the hex form, conventionally `key` with `_hex` appended.
 * @param soid Character key to report.
 */
void add_soid_rows(entry::Result& output,
                   std::string_view key,
                   std::string_view hexKey,
                   std::uint64_t soid) noexcept {
    static_cast<void>(entry::add_row(output, key, number_text("%llu", soid)));
    static_cast<void>(entry::add_row(output, hexKey, number_text("%016llX", soid)));
}

/**
 * Sets a summary that has to carry a number.
 * @param output Result whose summary is set.
 * @param format `printf` format.
 * @param arguments Format arguments.
 */
template <typename... Arguments>
void set_summary_line(entry::Result& output, const char* format, Arguments... arguments) noexcept {
    std::array<char, entry::kHelpCapacity> sentence{};
    const int written = std::snprintf(sentence.data(), sentence.size(), format, arguments...);
    if (written <= 0) {
        return;
    }
    const auto produced = static_cast<std::size_t>(written);
    // snprintf reports what it would have written, so a long sentence is clamped to what it did.
    const std::size_t length = produced < sentence.size() ? produced : sentence.size() - 1;
    entry::set_summary(output, std::string_view{sentence.data(), length});
}

/** @param value Class to name. @return Its lowercase name, as the roster prints and reads it. */
[[nodiscard]] std::string_view class_name(state::CharacterClass value) noexcept {
    switch (value) {
    case state::CharacterClass::titan:
        return "titan";
    case state::CharacterClass::hunter:
        return "hunter";
    case state::CharacterClass::warlock:
        return "warlock";
    }
    // A class outside the three is not a class this build authored, and naming it would invent a
    // word a caller could then type back and never match.
    return "";
}

/**
 * Finds the character the account currently has selected.
 * @param account Snapshot to search.
 * @param index Receives the selected character's index only when one is selected.
 * @return True when exactly one character carries the flag.
 */
[[nodiscard]] bool selected_index(const state::AccountState& account, std::size_t& index) noexcept {
    std::size_t found = account.characterCount;
    std::size_t count = 0;
    for (std::size_t position = 0; position < account.characterCount; ++position) {
        if (account.characters[position].selected) {
            found = position;
            ++count;
        }
    }
    // `set_selected_character` clears every flag before setting one, so more than one set flag is
    // a State this module did not produce and should not report as a selection.
    if (count != 1) {
        return false;
    }
    index = found;
    return true;
}

/**
 * Reads an index token.
 * @param token Whole argument token.
 * @param index Receives the parsed value, which may still be beyond the roster.
 * @return True when the token is nothing but digits and short enough to be an index.
 */
[[nodiscard]] bool read_index(std::string_view token, std::size_t& index) noexcept {
    if (token.empty() || token.size() > kIndexTokenDigits) {
        return false;
    }
    std::size_t value = 0;
    for (const char digit : token) {
        if (digit < '0' || digit > '9') {
            return false;
        }
        value = (value * 10) + static_cast<std::size_t>(digit - '0');
    }
    index = value;
    return true;
}

/**
 * Finds the one character of a named class.
 * @param account Snapshot to search.
 * @param name Folded class name.
 * @param index Receives the character's index when exactly one carries that class.
 * @return How many characters of that class the account owns.
 */
[[nodiscard]] std::size_t
find_class(const state::AccountState& account, std::string_view name, std::size_t& index) noexcept {
    std::size_t matches = 0;
    for (std::size_t position = 0; position < account.characterCount; ++position) {
        if (!entry::equals_folded(class_name(account.characters[position].characterClass), name)) {
            continue;
        }
        if (matches == 0) {
            index = position;
        }
        ++matches;
    }
    return matches;
}

/** Reports every character the account owns and which one is selected. */
void run_list(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    static_cast<void>(arguments);
    const state::AccountState account = state::account_snapshot();
    static_cast<void>(entry::add_row(
        output, "count", integer_value(static_cast<std::int64_t>(account.characterCount))));
    std::size_t selected = 0;
    const bool hasSelection = selected_index(account, selected);
    // -1 rather than an absent row, so a caller reads the same rows on every answer and one
    // comparison tells it whether a pick has happened yet.
    static_cast<void>(
        entry::add_row(output,
                       "selected_index",
                       integer_value(hasSelection ? static_cast<std::int64_t>(selected) : -1)));

    const std::size_t reported =
        account.characterCount < kRosterCapacity ? account.characterCount : kRosterCapacity;
    for (std::size_t index = 0; index < reported; ++index) {
        const state::CharacterState& current = account.characters[index];
        add_soid_rows(output, kSoidKeys[index], kSoidHexKeys[index], current.soid);
        static_cast<void>(entry::add_row(
            output, kClassKeys[index], text_value(class_name(current.characterClass))));
        static_cast<void>(
            entry::add_row(output, kSelectedKeys[index], boolean_value(current.selected)));
    }

    if (account.characterCount == 0) {
        output.status = entry::Status::refused;
        entry::set_summary(output,
                           "This account owns no characters, so there is nothing to select. The "
                           "roster is authored in settings and rebased onto the Client's key.");
        return;
    }
    output.status = entry::Status::ok;
    if (!hasSelection) {
        set_summary_line(output,
                         "%zu characters, none selected. A pick has not happened yet on this run.",
                         account.characterCount);
        return;
    }
    const std::string_view chosen = class_name(account.characters[selected].characterClass);
    set_summary_line(output,
                     "%zu characters. The selected one is index %zu, the %.*s.",
                     account.characterCount,
                     selected,
                     static_cast<int>(chosen.size()),
                     chosen.data());
}

/** Moves the server's character selection to the character a class name or an index picks. */
void run_select(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    const std::string_view token{arguments[0].text.data(), arguments[0].textLength};
    const state::AccountState account = state::account_snapshot();
    static_cast<void>(entry::add_row(
        output, "count", integer_value(static_cast<std::int64_t>(account.characterCount))));
    if (account.characterCount == 0) {
        output.status = entry::Status::refused;
        entry::set_summary(output,
                           "This account owns no characters, so nothing can be selected. The "
                           "selection is unchanged.");
        return;
    }

    std::size_t index = 0;
    if (read_index(token, index)) {
        if (index >= account.characterCount) {
            output.status = entry::Status::refused;
            set_summary_line(output,
                             "Index %zu is beyond this account's %zu characters, whose indices run "
                             "from 0. The selection is unchanged.",
                             index,
                             account.characterCount);
            return;
        }
    } else {
        const std::size_t matches = find_class(account, token, index);
        if (matches == 0) {
            output.status = entry::Status::refused;
            entry::set_summary(output,
                               "No character of that class, and that word is not an index. Run "
                               "character.list to see the classes this account authored.");
            return;
        }
        if (matches > 1) {
            output.status = entry::Status::refused;
            set_summary_line(output,
                             "%zu characters share that class, so the name does not pick one. Name "
                             "an index from character.list instead. The selection is unchanged.",
                             matches);
            return;
        }
    }

    std::size_t previous = 0;
    const bool hadSelection = selected_index(account, previous);
    // -1 here means the account had never been picked from. It reports that condition; it does
    // not restore it, and nothing else does either, so a caller reading -1 is reading the last
    // moment this run had no selection.
    static_cast<void>(
        entry::add_row(output,
                       "previous_index",
                       integer_value(hadSelection ? static_cast<std::int64_t>(previous) : -1)));

    const std::uint64_t soid = account.characters[index].soid;
    // State stopped reporting whether the call moved anything, so "changed" is read off the
    // snapshot this call was made against: the selection moves when it held no character or a
    // different key. The read-back below still reports where State actually settled.
    const bool changed = !hadSelection || account.characters[previous].soid != soid;
    // The snapshot decides which character the token means; the call re-finds it by key under the
    // State lock. That binds the two to a key rather than to a character, and a key is not a
    // stable name for one: `set_primary_soid` rebases every character key at sign-in, so a
    // sign-in landing between the snapshot and the call leaves this key naming nobody — which the
    // call answers by returning false — or naming a different index. The read-back below is what
    // tells the caller which of those happened.
    if (!state::set_selected_character(soid)) {
        output.status = entry::Status::failed;
        set_summary_line(output,
                         "State refused the key 0x%016llX. The roster moved under this call, or "
                         "the account no longer validates. The selection is unchanged.",
                         static_cast<unsigned long long>(soid));
        return;
    }

    // The console reads a value back after writing it, because a module may clamp or ignore a
    // write for a reason of its own (`console_invoke.cpp`). The same rule applies here even
    // though this is a command: State re-finds the character by key under its own lock, so only a
    // second snapshot can say which character it settled on. `index`, `class` and both key rows
    // are that snapshot; `count` and `previous_index` are deliberately not, because what they
    // report is the state the call was made against.
    const state::AccountState settled = state::account_snapshot();
    std::size_t settledIndex = 0;
    const bool settledOne = selected_index(settled, settledIndex);
    const std::uint64_t settledSoid = settledOne ? settled.characters[settledIndex].soid : 0;
    static_cast<void>(entry::add_row(
        output, "index", integer_value(settledOne ? static_cast<std::int64_t>(settledIndex) : -1)));
    add_soid_rows(output, "soid", "soid_hex", settledSoid);
    const std::string_view picked =
        settledOne ? class_name(settled.characters[settledIndex].characterClass)
                   : std::string_view{};
    static_cast<void>(entry::add_row(output, "class", text_value(picked)));
    static_cast<void>(entry::add_row(output, "changed", boolean_value(changed)));
    if (settledSoid != soid) {
        // The write was accepted and something moved the selection again before this read. The
        // rows say what State holds, which is the only thing worth reporting once the two differ.
        output.status = entry::Status::failed;
        set_summary_line(output,
                         "State took the key 0x%016llX, but the read-back finds %s. Something else "
                         "moved the selection; the rows report what State holds now.",
                         static_cast<unsigned long long>(soid),
                         settledOne ? "another character" : "no selection");
        return;
    }
    output.status = entry::Status::ok;
    // Publishing only on a move is deliberate: arming costs a whole account graph on the wire, and
    // re-selecting the character already selected has nothing for the Client to apply. The call is
    // made here, after `set_selected_character` has returned, because that function takes the State
    // lock and this one takes the BAP session lock. Neither orders itself against the other, so the
    // two are never held at once.
    const std::size_t armed = changed ? server::bap::publish_local_account_mutation() : 0;
    static_cast<void>(
        entry::add_row(output, "armed_peers", integer_value(static_cast<std::int64_t>(armed))));
    // The widest sentence this can produce — the single-digit index a roster of `kRosterCapacity`
    // allows, `warlock`, sixteen hex digits and the longest of the three clauses — is 168 bytes of
    // the 191 `kHelpCapacity` leaves for one, so the advice is written to that budget rather than
    // to what reads best. A driver measures it, because nothing here can.
    const char* delivery = nullptr;
    if (!changed) {
        delivery = "Nothing was published.";
    } else if (armed == 0) {
        delivery = "No client is connected, so the boot's first image will carry it.";
    } else {
        delivery = "A refresh is armed and goes out on the Client's next frame.";
    }
    set_summary_line(output,
                     "State now selects index %zu, the %.*s, key 0x%016llX. %s %s",
                     settledIndex,
                     static_cast<int>(picked.size()),
                     picked.data(),
                     static_cast<unsigned long long>(settledSoid),
                     changed ? "The selection moved." : "It was already selected.",
                     delivery);
}

} // namespace

/** Publishes the character roster and its selection as console entries. */
bool initialize() noexcept {
    registry::Descriptor list{};
    list.name = "character.list";
    list.help = "Reports every character the account owns: its key in decimal and hex, its class, "
                "and which one State selects. The keys are account data, rebased at sign-in: one "
                "read now is stale after it.";
    list.kind = registry::Kind::command;
    list.invoke = &run_list;

    registry::Descriptor select{};
    select.name = "character.select";
    // The last clause is advice rather than description, and it is here because it is the one
    // thing a caller gets wrong. A move now arms the same account refresh a ws-504 arms for the
    // other peers, so the Client is told; what the Client *does* with it in world is its own
    // decision and this help does not promise one.
    select.help = "Moves State's character selection, by class or by index in character.list. "
                  "Before sign-in this is the boot's character; after it the move is published to "
                  "the Client as an account refresh. The armed_peers row says whether it went.";
    select.kind = registry::Kind::command;
    select.arguments = kSelectArguments;
    select.invoke = &run_select;

    const std::array entries{list, select};
    return registry::register_entries(entries) == registry::RegistrationResult::registered;
}

/** Removes the character entries. */
void shutdown() noexcept {
    static_cast<void>(registry::unregister_prefix(kPrefix));
}

} // namespace sunrise::server::character::console
