/**
 * Publishes the memory primitives as console commands, so an agent driving the console through
 * `console_run` can inspect and change the living process instead of only configuring it.
 *
 * Every read of an address a caller supplied goes through `probe::read`, and every store of one
 * goes through `probe::write`. Both refuse a range that is not wholly inside one committed region
 * of the permission they need; the write refuses more besides, and `probe::write`'s own comment
 * says what and why. That is the whole point of the module: a caller who mistypes an address gets
 * a status back and a game that is still running. Nothing here dereferences an address the caller
 * supplied — `mem.resolve` decodes the displacement out of the copy it already took, never out of
 * the game a second time — and `probe::write` logs every store, so no change reaches the process
 * without a line saying where it went and what it was.
 *
 * `mem.scan` and `mem.scan_data` are the one path that reads memory this module's gate has not
 * cleared, and the exception is deliberate rather than overlooked. They hand `collect_matches`
 * whole section spans, and `collect_matches` dereferences them in this thread. What those spans
 * do pass is the header read: `probe::main_image_sections` reads the DOS header, the NT headers
 * and every section header through `probe::read`, bounds each span by the section's own
 * `Misc.VirtualSize` against `SizeOfImage`, refuses the enumeration outright if any section
 * escapes it, and queries the first byte of each survivor. **The span itself is not gated** — only
 * its description is — and saying otherwise would be the misattribution this paragraph exists to
 * avoid.
 *
 * Gating the span was considered and rejected. The reason is not that it is hard: a walk of
 * `query_region` from the section base until the whole span is proven covered, followed by handing
 * `collect_matches` the untouched whole span, would answer both of the obvious objections — that
 * `probe::readable` is all-or-nothing over one region while detour page-protection changes split a
 * section into several, and that scanning each sub-region separately would drop a match straddling
 * a boundary. The reason is that such a walk would buy no safety. `VirtualQuery` then `memchr` is
 * time-of-check to time-of-use with nothing in between: on the read path the copy itself is
 * `ReadProcessMemory`, so the kernel re-validates and reports a race as a failed call, but a scan
 * dereferences the span in this thread and a coverage proof taken beforehand is stale the instant
 * it is written down. It would convert an honest ungated read into a gated-looking one, which is
 * worse than the state it replaced. The first-byte query in `main_image_sections` is named a
 * filter for exactly that reason: it rejects a header that describes a span the loader did not
 * map, and claims nothing whatever about the rest of the span.
 *
 * One thing did change with `mem.scan_data`, and it should be said plainly rather than folded into
 * the paragraph above. The executable sweep's exposure was inherited: `patterns::resolve_all`
 * already sweeps exactly those spans at startup to resolve every hook, so scanning them added no
 * new dereference to the process. The data sweep's exposure is **new** — nothing in this
 * repository read `.data` end to end before. What carries it is that an image mapping's sections
 * are committed by the loader for the life of the process, that the span is bounded by the image's
 * own headers rather than by anything a caller typed, and that the alternative was leaving the
 * investigation this module exists for unable to look at data at all.
 *
 * `mem.scan_heap` reads memory of a third kind, and what it is exposed to has to be stated on its
 * own rather than folded into the paragraphs above, because the argument carrying them does not
 * carry it. Its walk queries each region and searches it immediately, so the window between the
 * check and the use is as narrow as a walk can make it — and that is exactly where the comparison
 * stops running in its favour. An image section is committed by the loader for the life of the
 * process, so the gap there is a formality: nothing can take the mapping away. The heap is
 * precisely the memory the game frees while it runs, so the gap is real, it lasts as long as
 * searching the region takes — up to a gibibyte of scanning — and a region freed or re-protected
 * inside it faults in this thread. **The query buys a filter, not a guarantee.**
 *
 * What that filter is for, said precisely, because an earlier revision of this paragraph flattened
 * two different reasons into one and made the filter sound more protective than it is. Reserved,
 * free and no-access regions are excluded for safety: reading one faults every time, not
 * occasionally. A guard page is excluded for a sharper reason than its own fault — touching one
 * raises *and clears the guard bit*, and on a thread stack that bit is how the game grows the
 * stack, so a sweep that read it would not merely fault, it would consume something the game
 * needs. Image and file-view regions are excluded for **coverage, not safety**: they are perfectly
 * readable, and they are left out because `mem.scan` and `mem.scan_data` already sweep the image
 * and a view of a file is not where a live object lives. None of the five is a race.
 *
 * The race itself — another thread unmapping a region this one is halfway through — the filter
 * cannot touch, so it is caught instead of documented. `collect_matches_guarded` runs the scan
 * under `__try`, and a fault ends that region's scan rather than the process; the region is
 * counted, and a non-zero count clears `swept_all` so no absence claim outlives the bytes that
 * were actually read. That is the same answer `spawn_gate_record_dump.cpp` gives to the same
 * problem, which is also why the obvious worry about SEH under this game's anti-tamper is already
 * settled — it is relied on in this process today. Counted rather than estimated: three
 * first-party files catch with the blanket filter (`bootstrap_token_publish.cpp:28`,
 * `spawn_gate_record_dump.cpp:66`, `retail_log_enqueue_observer.cpp:50`), and two more use
 * `__try`/`__finally`, which has no filter at all and so is precedent for SEH working here but
 * not for any filter.
 *
 * `mem.watch` reads that same third kind of memory, for the same reason and at the same risk, so
 * everything the paragraphs above say about `mem.scan_heap`'s exposure applies to it unchanged: it
 * walks with the same `probe::sweep_heap`, keeps the same regions under the same filter, and
 * dereferences them in this thread under the same `__try`. Two differences are worth naming rather
 * than leaving to be inferred. It reads *every* byte of every region it keeps, where a scan can
 * stop at the first match, so the exposure is the whole heap on every call rather than a prefix of
 * it. And a photograph of one region's pages guards **each page** instead of the whole region, so
 * a fault there costs 4 KiB of coverage rather than a gibibyte — which is also why its own time
 * budget can be read once per page and overruns by one page, where the sweep's is read between
 * regions and overruns by one of them.
 *
 * The photograph itself is static storage — a table of region fingerprints, a second one to
 * compare against, and a table of page fingerprints — because this module allocates nothing and
 * the photograph has to outlive the call that took it. It is touched only from these handlers, and
 * every handler runs on the one thread that drains the console queue: `queue::drain` is called from
 * exactly one place in this repository (`mcp::on_frame`, in `src/mcp/mcp_runtime.cpp`), and
 * only through a `DrainGate` that turns a second thread away, so no two handlers ever run at once.
 * That is a fact about the call graph rather than a guarantee the type system gives: a second
 * caller of `queue::drain` would need a lock here.
 *
 * The two alternatives were weighed and remain unnecessary. Copying each region through
 * `ReadProcessMemory` before searching it would move the fault into the kernel's lap and return a
 * failed copy — it is why `probe::read` copies that way — at the price of the copy itself. (An
 * earlier revision priced that at 2.8 GiB/s, which was the *cross-process* rate while faulting
 * 2.3 GiB back into the working set, and overstated the penalty by roughly half; an in-process
 * copy into a staging buffer that stays in cache is cheaper than that. The reason it is not needed
 * is the guard, not the price.) Suspending every other thread for the length of the sweep would
 * also remove the race, and risks deadlocking against a suspended thread holding the allocator's
 * lock.
 */

#include "memory_console.h"

#include <Windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>

#include "../../console/registry/console_registry.h"
#include "../../../client/patterns/image_scan.h"
#include "../../../client/patterns/registry.h"
#include "memory_probe.h"

namespace sunrise::client::memory::console {
namespace {

namespace entry = core::console;
namespace registry = core::console::registry;

/**
 * Match addresses one scan reports.
 *
 * A result holds 16 rows and the count and cap flag take two of them. Eight addresses is already
 * well past what a caller needs to see that a signature is not unique and to choose a longer one:
 * a signature matching nine times is one to rewrite, not a list to read.
 */
inline constexpr std::size_t kMaxScanMatches = 8;

/**
 * Addresses one answer names.
 *
 * A region-level comparison spends nine rows on its counts — the granularity, four ways the map can
 * differ, the unreadable hole, the coverage flag and the length of the list — so seven is exactly
 * what `kRowCapacity` has left, and the same window is used on every answer so a caller pages by
 * adding seven rather than by reading a width off the result.
 *
 * Seven is a window and not a limit, which is the difference this number rests on. Measured on the
 * running game at the character-select screen: **158 to 186 pages of one 331 MiB region change in
 * a second of the game merely animating**, and 233 to 265 across a hover of the character list. A
 * command that named eight of those and stopped could find nothing, because the eight it names are
 * the eight lowest and they are the same eight every time. `from` is what makes the rest reachable.
 */
inline constexpr std::size_t kMaxWatchReported = 7;

/**
 * Addresses one comparison keeps for a caller to page through.
 *
 * Not a second ceiling on what may change, but the length of the list `from` walks. At the region
 * level it is `probe::kWatchRegionCapacity`, so it holds every region a photograph can hold and a
 * region-level comparison never truncates. At the page level a busy region can outrun it, and the
 * `listed` row says when it did.
 *
 * Larger would be worse rather than better: a caller reads this list seven at a time, so four
 * thousand entries is already 585 round trips, and a list nobody can finish reading costs eight
 * bytes an entry to store and nothing to anyone. What a caller with more changed pages than this
 * does is narrow what it changes between the two photographs, not read further.
 */
inline constexpr std::size_t kWatchChangedCapacity = probe::kWatchRegionCapacity;

/** Row keys for the addresses an ambiguous scan reports, so no key has to be built at run time. */
constexpr std::array<std::string_view, kMaxScanMatches> kMatchKeys{"address_0",
                                                                   "address_1",
                                                                   "address_2",
                                                                   "address_3",
                                                                   "address_4",
                                                                   "address_5",
                                                                   "address_6",
                                                                   "address_7"};

/**
 * Row keys for the addresses an answer reports, kept apart from the scan's so the two never drift.
 *
 * The number in the key is the position in the window and not the index in the list, which is what
 * `from` carries: a caller reading `changed_0` after `mem.changed 21` is looking at entry 21.
 */
constexpr std::array<std::string_view, kMaxWatchReported> kChangedKeys{
    "changed_0", "changed_1", "changed_2", "changed_3", "changed_4", "changed_5", "changed_6"};

/**
 * Arguments of `mem.read`.
 *
 * The address declares no bounds. `Argument` carries its bounds as `double`, and although a
 * user-mode x64 address stays below 2^53 and so round-trips exactly today, an address check that
 * depends on floating-point precision is a debt that would be paid silently and far from its
 * cause: a read of the wrong place, with no diagnostic. The handler checks it in `std::int64_t`
 * instead. The count does declare bounds, because it is a small number the row budget fixes and
 * `double` represents it exactly by construction.
 */
constexpr std::array<registry::Argument, 2> kReadArguments{
    registry::Argument{"address",
                       "Absolute address to read, as a decimal number.",
                       entry::Type::integer,
                       0.0,
                       0.0,
                       {}},
    registry::Argument{"count",
                       "Bytes to read, from 1 to 256.",
                       entry::Type::integer,
                       1.0,
                       static_cast<double>(probe::kMaxReadBytes),
                       {}}};

/** The one argument `mem.resolve` takes, declared unbounded for the reason above. */
constexpr std::array<registry::Argument, 1> kResolveArguments{
    registry::Argument{"address",
                       "Address of the 4-byte RIP-relative displacement, as a decimal number.",
                       entry::Type::integer,
                       0.0,
                       0.0,
                       {}}};

/**
 * Arguments both scans take: a signature written as one to four parts.
 *
 * One console text value carries 31 bytes and this repository's own signatures are longer than
 * that — `kTransportKind` is 56 — so a signature that arrived as one token could not express the
 * things it was needed for. The parts are concatenated in order, and every part after the first
 * may be left off, so the ordinary short signature is still one word.
 */
constexpr std::array<registry::Argument, 4> kScanArguments{
    registry::Argument{"signature",
                       "Space-free hex bytes, two characters each, ?? for a wildcard, at most 31 "
                       "bytes. For example 488BD9C74138????.",
                       entry::Type::text,
                       0.0,
                       0.0,
                       {},
                       false},
    registry::Argument{"part_2",
                       "More of the same signature, appended to the first part. Optional.",
                       entry::Type::text,
                       0.0,
                       0.0,
                       {},
                       true},
    registry::Argument{"part_3",
                       "More of the same signature, appended to the second part. Optional.",
                       entry::Type::text,
                       0.0,
                       0.0,
                       {},
                       true},
    registry::Argument{"part_4",
                       "More of the same signature, appended to the third part. Optional.",
                       entry::Type::text,
                       0.0,
                       0.0,
                       {},
                       true}};

/**
 * Arguments of `mem.write`.
 *
 * The address is unbounded for the same reason `mem.read`'s is. The bytes are one token and stay
 * one token: `probe::write` explains why a store is deliberately not widened the way a signature
 * is.
 */
constexpr std::array<registry::Argument, 2> kWriteArguments{
    registry::Argument{"address",
                       "Absolute address to write, as a decimal number.",
                       entry::Type::integer,
                       0.0,
                       0.0,
                       {}},
    registry::Argument{"bytes",
                       "Space-free hex bytes, two characters each, no wildcards, at most 31 "
                       "bytes. For example 01000000.",
                       entry::Type::text,
                       0.0,
                       0.0,
                       {}}};

/**
 * The one argument `mem.watch` takes, declared unbounded for the reason `mem.read`'s is.
 *
 * Optional, because the two granularities are one command rather than two: a caller starts with no
 * argument to find out which region moved, then feeds one of the addresses that answer gave back
 * to the same command to find out which page of it did. Splitting them would make the second
 * command's name a thing to remember at exactly the moment the first one has just produced its
 * argument.
 */
constexpr std::array<registry::Argument, 1> kWatchArguments{
    registry::Argument{"address",
                       "Address inside the region whose pages to fingerprint; that region need "
                       "not be private. Leave it off to fingerprint every private region.",
                       entry::Type::integer,
                       0.0,
                       0.0,
                       {},
                       true}};

/**
 * The one argument `mem.changed` takes: where in the last comparison's list to read from.
 *
 * Optional, because the ordinary call is the one that makes the comparison, and only a caller that
 * has read the count and wants the rest of the list needs to say where to continue. Given it, the
 * command reports the stored list and takes no photograph at all, so paging costs no sweep and
 * every window belongs to one comparison rather than to as many comparisons as there were calls.
 */
constexpr std::array<registry::Argument, 1> kChangedArguments{
    registry::Argument{"from",
                       "Index into the last comparison's list of changed addresses. Leave it off "
                       "to compare afresh and read that list from its start.",
                       entry::Type::integer,
                       0.0,
                       0.0,
                       {},
                       true}};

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
 * @param address Address to render.
 * @return The address as a 16-digit hex text value, which is the form a disassembler takes.
 */
[[nodiscard]] entry::Value address_text(std::uintptr_t address) noexcept {
    std::array<char, probe::kAddressTextCapacity + 1> digits{};
    const std::size_t length = probe::format_address(address, digits);
    return text_value(std::string_view{digits.data(), length});
}

/**
 * Adds both forms of one address: the decimal a caller feeds back to another command, and the hex
 * a reader pastes into a disassembler. The console's integer parser takes decimal only, so a
 * result that offered hex alone could not be acted on without a conversion by hand.
 *
 * @param output Result to append to.
 * @param key Row name for the decimal form.
 * @param hexKey Row name for the hex form, conventionally `key` with `_hex` appended.
 * @param address Address to report.
 */
void add_address_rows(entry::Result& output,
                      std::string_view key,
                      std::string_view hexKey,
                      std::uintptr_t address) noexcept {
    static_cast<void>(
        entry::add_row(output, key, integer_value(static_cast<std::int64_t>(address))));
    static_cast<void>(entry::add_row(output, hexKey, address_text(address)));
}

/**
 * Sets a summary that has to carry a number.
 *
 * The console's own formatter prints values, not sentences, so the one place a number reaches
 * prose is here. Truncation is bounded by the buffer, which is the summary's own capacity.
 *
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

/** @param status Refusal to explain. @return The sentence naming what to change in the text. */
[[nodiscard]] std::string_view signature_complaint(probe::SignatureStatus status) noexcept {
    switch (status) {
    case probe::SignatureStatus::empty:
        return "A signature needs at least one byte.";
    case probe::SignatureStatus::tooLong:
        return "A signature carries at most 31 bytes, written as 62 characters.";
    case probe::SignatureStatus::oddLength:
        // The ceiling is named here and not only under tooLong, because 63 characters is odd and
        // is also the last length the console lets through: a caller who has been told to lengthen
        // their signature meets this message at the wall, and it has to say where the wall is.
        return "A signature spends two characters on every byte, so its length is even and at "
               "most 62.";
    case probe::SignatureStatus::badCharacter:
        return "A signature holds hex digits and question marks only, and never a space.";
    case probe::SignatureStatus::halfWildcard:
        return "A wildcard byte is written as two question marks, never one.";
    case probe::SignatureStatus::allWildcard:
        return "A signature of nothing but wildcards matches everywhere and answers nothing.";
    case probe::SignatureStatus::ok:
        break;
    }
    return "";
}

/** @param status Refusal to explain. @return The sentence naming what to change in the byte run. */
[[nodiscard]] std::string_view byte_complaint(probe::ByteTextStatus status) noexcept {
    switch (status) {
    case probe::ByteTextStatus::empty:
        return "A write needs at least one byte.";
    case probe::ByteTextStatus::tooLong:
        return "A write carries at most 31 bytes, written as 62 characters.";
    case probe::ByteTextStatus::oddLength:
        return "A write spends two characters on every byte, so its length is even and at most "
               "62.";
    case probe::ByteTextStatus::badCharacter:
        return "A write holds hex digits only: never a space, and never a wildcard, because a "
               "wildcard leaves no byte to store.";
    case probe::ByteTextStatus::ok:
        break;
    }
    return "";
}

/**
 * Converts an address to the mutable pointer `patterns::ImageRange` carries.
 *
 * That range type has held a non-const span since long before this module existed and nothing on
 * the scan path writes through it. The bits are copied rather than cast for the same reason
 * `probe::as_byte_pointer` copies them: an integer-to-pointer cast is the one the toolchain may
 * treat as provenance-free.
 *
 * @param address Address to convert.
 * @return A pointer holding the same bits.
 */
[[nodiscard]] std::byte* scan_pointer(std::uintptr_t address) noexcept {
    std::byte* pointer = nullptr;
    static_assert(sizeof pointer == sizeof address);
    std::memcpy(&pointer, &address, sizeof pointer);
    return pointer;
}

/**
 * Finds the section one address falls in.
 * @param sections Sections the sweep enumerated.
 * @param address Address to place.
 * @return The section holding it, or null when none does.
 */
[[nodiscard]] const probe::ImageSection* section_of(const probe::ImageSections& sections,
                                                    std::uintptr_t address) noexcept {
    for (std::size_t index = 0; index < sections.count; ++index) {
        const probe::ImageSection& section = sections.items[index];
        if (address >= section.base && address - section.base < section.size) {
            return &section;
        }
    }
    return nullptr;
}

/**
 * Reports what the gate found when it refused, rather than only that it refused.
 *
 * The gate is all-or-nothing, so a structure that ends near a section boundary makes an otherwise
 * reasonable read fail outright. Without these rows the caller cannot tell "nothing is mapped
 * here" from "you asked for forty bytes too many", and has to binary-search the count by hand —
 * several wasted round trips for every structure. `query_region` already computed all of it.
 *
 * @param output Result to append the region rows to.
 * @param address Address the caller asked about.
 * @return Bytes readable from `address`, which is zero when nothing there can be read.
 */
[[nodiscard]] std::size_t report_region(entry::Result& output, std::uintptr_t address) noexcept {
    probe::Region region{};
    if (!probe::query_region(address, region)) {
        return 0;
    }
    add_address_rows(output, "region_base", "region_base_hex", region.base);
    add_address_rows(output, "region_end", "region_end_hex", region.base + region.size);
    static_cast<void>(entry::add_row(output, "region_readable", boolean_value(region.readable)));
    if (!region.readable || address < region.base || address - region.base >= region.size) {
        return 0;
    }
    return region.size - (address - region.base);
}

/**
 * Reports a refused read, naming its cause.
 * @param output Result to fill.
 * @param status Refusal, which must not be `ok`.
 * @param address Address the caller asked about.
 */
void report_read_failure(entry::Result& output,
                         probe::ReadStatus status,
                         std::uintptr_t address) noexcept {
    switch (status) {
    case probe::ReadStatus::emptyRange:
        output.status = entry::Status::outOfRange;
        entry::set_summary(output, "A read of zero bytes asks for nothing.");
        return;
    case probe::ReadStatus::tooLarge:
        output.status = entry::Status::outOfRange;
        set_summary_line(
            output, "At most %zu bytes may be read in one call.", probe::kMaxReadBytes);
        return;
    case probe::ReadStatus::unreadable:
    case probe::ReadStatus::ok:
        break;
    }
    output.status = entry::Status::failed;
    const std::size_t readable = report_region(output, address);
    static_cast<void>(entry::add_row(
        output, "readable_bytes", integer_value(static_cast<std::int64_t>(readable))));
    if (readable == 0) {
        set_summary_line(output,
                         "Nothing readable is mapped at 0x%016llX. Nothing was read and the game "
                         "is untouched.",
                         static_cast<unsigned long long>(address));
        return;
    }
    // The caller asked for more than this; saying how much is there turns a refusal into the next
    // command they should type.
    set_summary_line(output,
                     "Only %zu bytes are readable from 0x%016llX. Nothing was read and the game "
                     "is untouched.",
                     readable,
                     static_cast<unsigned long long>(address));
}

/**
 * Reads an address argument.
 * @param value Argument already read as an integer.
 * @param output Result, filled with a refusal when the address cannot be one.
 * @param address Receives the address on success.
 * @return True when the argument is a usable address.
 */
[[nodiscard]] bool read_address_argument(const entry::Value& value,
                                         entry::Result& output,
                                         std::uintptr_t& address) noexcept {
    if (value.integer <= 0) {
        output.status = entry::Status::outOfRange;
        entry::set_summary(output,
                           "An address is a positive decimal number; the lowest page is never "
                           "mapped, so zero and below cannot be read.");
        return false;
    }
    address = static_cast<std::uintptr_t>(value.integer);
    return true;
}

/** Reports where the game's own image is mapped. */
void run_module(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    static_cast<void>(arguments);
    probe::MainImage image{};
    if (!probe::main_image(image)) {
        output.status = entry::Status::failed;
        entry::set_summary(output,
                           "The main image headers could not be read, so its base and size are "
                           "unknown.");
        return;
    }
    add_address_rows(output, "base", "base_hex", image.base);
    static_cast<void>(
        entry::add_row(output, "size", integer_value(static_cast<std::int64_t>(image.size))));
    add_address_rows(output, "end", "end_hex", image.base + image.size);
    set_summary_line(output,
                     "Main image at 0x%016llX, %zu bytes.",
                     static_cast<unsigned long long>(image.base),
                     image.size);
    output.status = entry::Status::ok;
}

/** Dumps a bounded range of the process's memory as hexdump rows. */
void run_read(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    std::uintptr_t address = 0;
    if (!read_address_argument(arguments[0], output, address)) {
        return;
    }
    // The count arrives inside its declared bounds, so this conversion cannot produce a size the
    // read would then have to refuse; `probe::read` checks it again all the same.
    const auto count = static_cast<std::size_t>(arguments[1].integer);

    std::array<std::byte, probe::kMaxReadBytes> bytes{};
    const probe::ReadStatus status = probe::read(address, count, bytes);
    if (status != probe::ReadStatus::ok) {
        report_read_failure(output, status, address);
        return;
    }

    for (std::size_t offset = 0; offset < count; offset += probe::kBytesPerRow) {
        const std::size_t remaining = count - offset;
        const std::size_t width = remaining < probe::kBytesPerRow ? remaining : probe::kBytesPerRow;
        probe::HexRow row{};
        if (!probe::format_row(address + offset, std::span(bytes).subspan(offset, width), row)) {
            break;
        }
        // The row key is the address and the row text is that row's bytes: one hexdump line does
        // not fit a single text value, and this is the split the console model already offers.
        static_cast<void>(
            entry::add_row(output,
                           std::string_view{row.address.data(), row.addressLength},
                           text_value(std::string_view{row.bytes.data(), row.bytesLength})));
    }
    set_summary_line(
        output, "Read %zu bytes at 0x%016llX.", count, static_cast<unsigned long long>(address));
    output.status = entry::Status::ok;
}

/**
 * Compiles the signature every sweep takes, and fills the refusal when it will not compile.
 *
 * Shared by all three sweeps, so a caller who has learned one command's complaints has learned
 * the others', and so the part number a refusal names cannot drift between them.
 *
 * @param arguments One to four signature parts, as the console passed them.
 * @param output Result, filled with a refusal only when the text is not a signature.
 * @param signature Storage receiving the compiled bytes.
 * @param count Receives the byte count, zero unless the signature compiled.
 * @return True when the signature compiled.
 */
[[nodiscard]] bool read_signature_arguments(std::span<const entry::Value> arguments,
                                            entry::Result& output,
                                            std::span<patterns::PatternByte> signature,
                                            std::size_t& count) noexcept {
    count = 0;
    std::array<std::string_view, probe::kSignatureTokenCapacity> tokens{};
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        tokens[index] = std::string_view{arguments[index].text.data(), arguments[index].textLength};
    }
    const probe::SignatureParse parsed =
        probe::parse_signature_tokens(std::span(tokens.data(), arguments.size()), signature);
    if (parsed.status != probe::SignatureStatus::ok) {
        output.status = entry::Status::badArgument;
        // The part is named because a caller holding four of them cannot otherwise tell which one
        // to correct, and bisecting a signature by hand is the round trip this whole module is
        // trying to save.
        const std::string_view complaint = signature_complaint(parsed.status);
        set_summary_line(output,
                         "Signature part %zu: %.*s",
                         parsed.token + 1,
                         static_cast<int>(complaint.size()),
                         complaint.data());
        return false;
    }
    count = parsed.count;
    return true;
}

/**
 * Searches one half of the main image for one signature.
 *
 * The two halves are separate commands rather than one command with a selector because the console
 * carries four arguments in total and the signature already wants all four. Keeping them apart
 * also keeps the default safe: `mem.scan` still sweeps exactly what it always swept.
 *
 * @param arguments One to four signature parts.
 * @param output Result to fill.
 * @param executable True to sweep the executable sections, false to sweep the rest.
 */
void run_scan_half(std::span<const entry::Value> arguments,
                   entry::Result& output,
                   bool executable) noexcept {
    std::array<patterns::PatternByte, probe::kMaxSignatureBytes> signature{};
    std::size_t signatureBytes = 0;
    if (!read_signature_arguments(arguments, output, signature, signatureBytes)) {
        return;
    }

    probe::MainImage image{};
    probe::ImageSections sections{};
    if (!probe::main_image(image) || !probe::main_image_sections(sections)) {
        output.status = entry::Status::failed;
        entry::set_summary(output,
                           "The main image could not be read, so there was nothing to scan.");
        return;
    }
    std::array<patterns::ImageRange, probe::kSectionCapacity> ranges{};
    std::size_t sweptSections = 0;
    std::size_t sweptBytes = 0;
    for (std::size_t index = 0; index < sections.count; ++index) {
        const probe::ImageSection& section = sections.items[index];
        if (section.executable != executable) {
            continue;
        }
        ranges[sweptSections] =
            patterns::ImageRange{std::span(scan_pointer(section.base), section.size)};
        ++sweptSections;
        sweptBytes += section.size;
    }

    // The pattern's name is diagnostic only, so it says which sweep produced it.
    const patterns::Pattern pattern{executable ? "mem.scan" : "mem.scan_data",
                                    std::span(signature.data(), signatureBytes)};
    std::array<std::byte*, kMaxScanMatches> found{};
    const std::size_t matches =
        patterns::collect_matches(std::span(ranges.data(), sweptSections), pattern, found);

    static_cast<void>(
        entry::add_row(output, "matches", integer_value(static_cast<std::int64_t>(matches))));
    // What was swept is reported on every answer, because one of this image's sections is 81 MB of
    // packed ciphertext and a caller reading "no match" deserves to know how much was looked at.
    static_cast<void>(entry::add_row(
        output, "sections", integer_value(static_cast<std::int64_t>(sweptSections))));
    static_cast<void>(entry::add_row(
        output, "scanned_bytes", integer_value(static_cast<std::int64_t>(sweptBytes))));
    if (matches == 0) {
        output.status = entry::Status::failed;
        // A caller reading matches = 0 has to be told what was not looked at as well as what
        // was: neither sweep touches the heap, and a live object is the commonest thing being
        // hunted. Without that clause the most decision-changing fact about a miss is missing.
        set_summary_line(output,
                         executable ? "The signature matched nowhere in the %zu bytes of "
                                      "executable sections swept. The heap is not swept."
                                    : "The signature matched nowhere in the %zu bytes of readable "
                                      "data sections swept. The heap is not swept.",
                         sweptBytes);
        return;
    }
    if (matches > 1) {
        // Ambiguity is its own answer, distinct from finding nothing: the signature exists but is
        // too short to name one site, and the addresses below are what a caller extends it from.
        output.status = entry::Status::refused;
        static_cast<void>(
            entry::add_row(output, "capped", boolean_value(matches == kMaxScanMatches)));
        for (std::size_t index = 0; index < matches; ++index) {
            static_cast<void>(entry::add_row(
                output,
                kMatchKeys[index],
                integer_value(static_cast<std::int64_t>(probe::as_address(found[index])))));
        }
        // Reporting stops at the cap, so at that count the true number is unknown and the
        // sentence says so rather than claiming a total it did not finish counting.
        set_summary_line(output,
                         matches == kMaxScanMatches
                             ? "The signature matched at least %zu times; lengthen it until one "
                               "site is left."
                             : "The signature matched %zu times; lengthen it until one site is "
                               "left.",
                         matches);
        return;
    }

    const std::uintptr_t address = probe::as_address(found[0]);
    add_address_rows(output, "address", "address_hex", address);
    static_cast<void>(entry::add_row(
        output, "offset", integer_value(static_cast<std::int64_t>(address - image.base))));
    // Which section a match landed in is the first thing that says what was found: code, a
    // string table, a vtable or a live object. An address on its own says none of that.
    const probe::ImageSection* const landed = section_of(sections, address);
    if (landed != nullptr) {
        static_cast<void>(
            entry::add_row(output,
                           "section",
                           text_value(std::string_view{landed->name.data(), landed->nameLength})));
    }
    set_summary_line(output,
                     "One match at 0x%016llX, %llu bytes into the main image.",
                     static_cast<unsigned long long>(address),
                     static_cast<unsigned long long>(address - image.base));
    output.status = entry::Status::ok;
}

/** Searches the main image's executable sections for one signature. */
void run_scan(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    run_scan_half(arguments, output, true);
}

/** Searches the main image's readable, non-executable sections for one signature. */
void run_scan_data(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    run_scan_half(arguments, output, false);
}

/**
 * Decides which faults the heap scan may carry on from.
 *
 * Narrower than the blanket `EXCEPTION_EXECUTE_HANDLER` the three first-party catches in this
 * repository use: the two codes here are what reading a region that stopped being there produces,
 * and everything else — a stack overflow above all — is not a condition to resume a sweep from.
 * It is not a departure from the codebase, though an earlier revision of this comment presented it
 * as one: the vendored `detours/modules.cpp` guards its own module walks with exactly this
 * access-violation test, and this adds the in-page error beside it. Kept as a named function so
 * the decision can be read, and changed, in one place.
 *
 * @param code Exception code the guarded scan raised.
 * @return `EXCEPTION_EXECUTE_HANDLER` for a fault reading memory, `EXCEPTION_CONTINUE_SEARCH`
 *         otherwise.
 */
[[nodiscard]] int scan_fault_filter(DWORD code) noexcept {
    return code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR
               ? EXCEPTION_EXECUTE_HANDLER
               : EXCEPTION_CONTINUE_SEARCH;
}

/**
 * Searches one range under a fault guard, so a region that stopped being there ends the region's
 * scan instead of the process.
 *
 * This is the answer to the exposure this file's header describes: the walk queries a region and
 * searches it, and in between another thread may free it. The window is a whole region's scan
 * time, and an unhandled access violation on the console queue's thread ends the game — which is
 * the one thing no primitive here may do. `spawn_gate_record_dump.cpp` guards a sweep of memory
 * that may not be there the same way and for the same reason, as do two other first-party files
 * and the vendored Detours code this DLL already links, so the question of whether SEH survives
 * this process's anti-tamper is answered by the house rather than by argument.
 *
 * Its own function because MSVC refuses `__try` in a frame that also needs object unwinding
 * (C2712), and a leaf that holds nothing but scalars and spans cannot need it.
 *
 * @param ranges The one range to search.
 * @param pattern Compiled signature.
 * @param output Storage receiving match addresses.
 * @param faulted Set when the scan was ended by a fault. Never cleared here.
 * @return Matches written, or zero when the scan faulted.
 */
[[nodiscard]] std::size_t collect_matches_guarded(std::span<const patterns::ImageRange> ranges,
                                                  const patterns::Pattern& pattern,
                                                  std::span<std::byte*> output,
                                                  bool& faulted) noexcept {
    std::size_t produced = 0;
    __try {
        produced = patterns::collect_matches(ranges, pattern, output);
    } __except (scan_fault_filter(GetExceptionCode())) {
        // Whatever the scan had already written into `output` is abandoned with it: the caller
        // does not advance its count, so those slots are overwritten by the next region.
        faulted = true;
        produced = 0;
    }
    return produced;
}

/**
 * What one heap sweep is looking for, and what it has found so far.
 *
 * Carried through `probe::sweep_heap` as its opaque context: the walk describes regions and knows
 * nothing about signatures, which is what keeps this module's one ungated read inside this file.
 */
struct HeapScan {
    const patterns::Pattern* pattern{};
    std::span<std::byte*> found{};
    std::size_t count{};
    /** Base and size of the region the first match landed in, zero until one does. */
    std::uintptr_t regionBase{};
    std::size_t regionSize{};
    /**
     * Regions whose scan was ended by a fault. Not a diagnostic: it is what stops an absence
     * claim from quietly degrading into "absent from the parts that happened to still be there".
     */
    std::size_t faulted{};
};

/**
 * Searches one kept region, and stops the walk once there is nothing left to learn from it.
 *
 * This is the call that reads memory no gate has cleared, and this file's header says both what
 * that buys and what it does not.
 *
 * @param context The `HeapScan` the sweep is carrying.
 * @param region A committed, private, readable region.
 * @return True while there is still room for another match.
 */
[[nodiscard]] bool scan_region(void* context, const probe::Region& region) noexcept {
    auto* const scan = static_cast<HeapScan*>(context);
    const patterns::ImageRange range{std::span(scan_pointer(region.base), region.size)};
    const std::size_t before = scan->count;
    bool faulted = false;
    scan->count += collect_matches_guarded(
        std::span(&range, 1), *scan->pattern, scan->found.subspan(before), faulted);
    if (faulted) {
        // The region went away underneath the scan. Carrying on with the rest of the heap is the
        // useful thing to do, and counting it is what keeps the answer honest: whatever this
        // region held was never read, so no absence reported afterwards is an absence about it.
        ++scan->faulted;
        return true;
    }
    // The region of the *first* match, which is the region of the only match when there is one.
    // A caller holding a unique answer needs it to dump around the match; a caller holding
    // several has the addresses instead and comes back with a longer signature.
    if (before == 0 && scan->count != 0) {
        scan->regionBase = region.base;
        scan->regionSize = region.size;
    }
    // A full match list cannot become fuller, so the rest of the heap has nothing left to say.
    return scan->count < scan->found.size();
}

/** Searches the process's committed private memory — its heap — for one signature. */
void run_scan_heap(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    std::array<patterns::PatternByte, probe::kMaxSignatureBytes> signature{};
    std::size_t signatureBytes = 0;
    if (!read_signature_arguments(arguments, output, signature, signatureBytes)) {
        return;
    }

    // The pattern's name is diagnostic only, so it says which sweep produced it.
    const patterns::Pattern pattern{"mem.scan_heap", std::span(signature.data(), signatureBytes)};
    std::array<std::byte*, kMaxScanMatches> found{};
    HeapScan scan{&pattern, found, 0, 0, 0};
    const probe::HeapSweep sweep = probe::sweep_heap(&scan_region, &scan);

    static_cast<void>(
        entry::add_row(output, "matches", integer_value(static_cast<std::int64_t>(scan.count))));
    // What was swept is reported on every answer, for the reason the image sweeps report it and
    // one more: the heap is where the ceiling actually bites, so a caller reading any answer at
    // all needs to know how much of the process it is an answer about.
    static_cast<void>(
        entry::add_row(output, "regions", integer_value(static_cast<std::int64_t>(sweep.regions))));
    static_cast<void>(entry::add_row(
        output, "scanned_bytes", integer_value(static_cast<std::int64_t>(sweep.bytes))));
    // Beside the bytes because it qualifies them: the walk counts a region before handing it
    // over, so a region whose scan faulted is counted whole while it was read only as far as the
    // fault.
    static_cast<void>(entry::add_row(
        output, "faulted_regions", integer_value(static_cast<std::int64_t>(scan.faulted))));
    // A fault costs coverage exactly as a ceiling does, so it clears the same flag. Without this
    // an absence claim would degrade quietly into "absent from the parts that were still there",
    // which is the class of overclaim this module has been corrected for more than once.
    const bool sweptAll = sweep.status == probe::SweepStatus::completed && scan.faulted == 0;
    static_cast<void>(entry::add_row(output, "swept_all", boolean_value(sweptAll)));

    if (sweep.status == probe::SweepStatus::inconsistent) {
        // Windows does not describe a region a walk cannot step past, so this says the map was
        // read wrong rather than that the signature was absent, and refuses to report either.
        output.status = entry::Status::failed;
        set_summary_line(output,
                         "The walk of the address space could not go on, %zu bytes in. Nothing "
                         "beyond that point was searched.",
                         sweep.bytes);
        return;
    }
    if (scan.count == 0) {
        if (!sweptAll) {
            // Absence was never established, so this is not the answer the refusal below gives.
            output.status = entry::Status::failed;
            // The two ceilings ask for different corrections. Running out of time is the one a
            // caller can act on, and the action is in the signature: the scanner hunts its first
            // exact byte, so a signature that begins with a byte the heap is full of costs tens of
            // times one that begins with a byte it is not.
            set_summary_line(output,
                             sweep.status == probe::SweepStatus::timedOut
                                 ? "The sweep ran out of time after %zu bytes over %zu regions. A "
                                   "signature starting on a rarer byte sweeps far faster."
                                 : "The sweep stopped at its ceiling after %zu bytes over %zu "
                                   "regions, so nothing is known about the heap past that point.",
                             sweep.bytes,
                             sweep.regions);
            return;
        }
        // A signature that is not in the heap is a fact about the process, not a failure of the
        // command: it ran, it swept everything it sweeps, and this is what it found.
        //
        // **This deliberately disagrees with `run_scan_half` above, which reports `failed` for the
        // same event.** The review that produced the split judged `failed` there to be the defect
        // and this to be right, and the divergence is worth naming here rather than leaving for
        // whoever next reads the two side by side: an agent branching on status alone would draw
        // opposite conclusions from the same word. In this command `failed` means the sweep was
        // cut short — by a ceiling, by the budget, or by a walk that could not go on — and never
        // means "not there". `swept_all` is the row that answers coverage in every case, since a
        // sweep cut short after finding one match still reports `ok`.
        output.status = entry::Status::refused;
        // "Nowhere" is bounded by how the scan works: `collect_matches` takes each region on its
        // own, so a signature lying across the seam between two adjacent regions of one arena is
        // never assembled and never seen. The sentence has to carry that, or it claims more than
        // the sweep did.
        set_summary_line(output,
                         "No match in the %zu bytes of private memory swept, each region on its "
                         "own: one lying across a seam would be missed. The image is not swept: "
                         "mem.scan and mem.scan_data cover it.",
                         sweep.bytes);
        return;
    }
    if (scan.count > 1) {
        // Ambiguity is its own answer, distinct from finding nothing: the signature exists but is
        // too short to name one site, and the addresses below are what a caller extends it from.
        output.status = entry::Status::refused;
        static_cast<void>(
            entry::add_row(output, "capped", boolean_value(scan.count == kMaxScanMatches)));
        // These addresses ship without their `_hex` twins, and the row budget is what forbids the
        // twins rather than an oversight: eight matches in both forms is sixteen rows, and the
        // five accounting rows above are already spent. Decimal is the form that survives, because
        // it is the one the console's integer parser accepts and therefore the one a caller can
        // feed straight back into mem.read. `mem.changed`'s `changed_0..6` makes the same trade
        // for the same reason; this comment used to claim it was the only place, which the
        // comparison commands falsified.
        for (std::size_t index = 0; index < scan.count; ++index) {
            static_cast<void>(entry::add_row(
                output,
                kMatchKeys[index],
                integer_value(static_cast<std::int64_t>(probe::as_address(found[index])))));
        }
        set_summary_line(output,
                         sweptAll && scan.count < kMaxScanMatches
                             ? "The signature matched %zu times in the heap; lengthen it until one "
                               "site is left."
                             : "The signature matched at least %zu times in the heap; lengthen it "
                               "until one site is left.",
                         scan.count);
        return;
    }

    const std::uintptr_t address = probe::as_address(found[0]);
    add_address_rows(output, "address", "address_hex", address);
    // The region is what turns one address into something a caller can work with: mem.read walks
    // outward from it, and without the bounds the caller has to binary-search for them.
    add_address_rows(output, "region_base", "region_base_hex", scan.regionBase);
    static_cast<void>(entry::add_row(
        output, "region_size", integer_value(static_cast<std::int64_t>(scan.regionSize))));
    set_summary_line(output,
                     sweptAll ? "One match at 0x%016llX, in a private region of %zu bytes based at "
                                "0x%016llX."
                              : "One match at 0x%016llX, in a private region of %zu bytes based at "
                                "0x%016llX. The sweep stopped short, so another may lie past it.",
                     static_cast<unsigned long long>(address),
                     scan.regionSize,
                     static_cast<unsigned long long>(scan.regionBase));
    output.status = entry::Status::ok;
}

/**
 * Granularity a photograph was taken at.
 *
 * Carried because `mem.changed` has to answer in the granularity the photograph was taken at
 * rather than in whichever one the caller last thought about, and because "no photograph yet" is
 * the first mistake a caller makes and deserves a state of its own rather than an empty table that
 * would answer "nothing moved".
 */
enum class WatchMode : std::uint8_t {
    none,
    regions,
    pages,
};

/**
 * What the last photograph was, beside the fingerprints themselves.
 *
 * `complete` is the same distinction `swept_all` draws on the scan path: it says every region — or
 * every page — the walk found got an entry. An entry may still be `unreadable`, which is a hole in
 * the photograph rather than a gap in it, and `unreadable` counts those separately. The difference
 * matters at comparison time: a recorded hole comes back as `unknown`, while a region that never
 * got an entry at all would come back as one the game had freed.
 */
struct Watch {
    WatchMode mode{WatchMode::none};
    /** Entries the photograph holds: regions, or pages of one region. */
    std::size_t count{};
    std::size_t bytes{};
    std::size_t unreadable{};
    bool complete{};
    /** First address the photograph does not cover, which is every address when it is complete. */
    std::uintptr_t limit{};
    /** The region a page-level photograph is of. Zero in the other two modes. */
    std::uintptr_t regionBase{};
    std::size_t regionSize{};
};

Watch g_watch{};
/** The photograph `mem.watch` stored, which stays put until `mem.watch` replaces it. */
std::array<probe::RegionFingerprint, probe::kWatchRegionCapacity> g_photographed{};
/** The photograph `mem.changed` takes to compare against it, and throws away afterwards. */
std::array<probe::RegionFingerprint, probe::kWatchRegionCapacity> g_current{};
/** One fingerprint per page of the region a page-level photograph is of. */
std::array<std::uint32_t, probe::kWatchPageCapacity> g_pageHashes{};

/** Pages one word of the unreadable set marks. */
inline constexpr std::size_t kPagesPerWord = 64;

/**
 * Which pages of a page-level photograph could not be read.
 *
 * A bit each rather than a byte beside every fingerprint: the whole point of storing four bytes a
 * page is that the table stays at 2 MiB, and widening the entry to carry a flag would have cost
 * another 2 MiB to say one thing. Sixty-four kibibytes says it instead.
 */
std::array<std::uint64_t, probe::kWatchPageCapacity / kPagesPerWord> g_pageUnreadable{};

/**
 * The addresses the last comparison found changed, which `from` pages through.
 *
 * Kept so a caller reads one comparison rather than one comparison per window. It is emptied by
 * every `mem.watch`, because a list of what moved against a photograph that has been replaced is a
 * list of nothing a caller can act on, and a stale one that still answered would be worse than one
 * that refuses.
 */
std::array<std::uintptr_t, kWatchChangedCapacity> g_changed{};
/** Addresses the list holds, which is the smaller of the changed count and the list's capacity. */
std::size_t g_changedListed{};
/** Addresses the comparison found, which is what the list is short of when it is short. */
std::size_t g_changedTotal{};
/** Granularity the stored list is in, and `none` when no comparison has been made against it. */
WatchMode g_changedMode{WatchMode::none};

/** @param index Page to mark. @param state Whether reading it faulted. */
void mark_page_unreadable(std::size_t index, bool state) noexcept {
    const std::uint64_t bit = std::uint64_t{1} << (index % kPagesPerWord);
    std::uint64_t& word = g_pageUnreadable[index / kPagesPerWord];
    word = state ? (word | bit) : (word & ~bit);
}

/** @param index Page to test. @return True when reading it faulted when it was photographed. */
[[nodiscard]] bool page_unreadable(std::size_t index) noexcept {
    return (g_pageUnreadable[index / kPagesPerWord] & (std::uint64_t{1} << (index % kPagesPerWord)))
           != 0;
}

/**
 * Fingerprints one range under the same fault guard the scan uses, for the same reason.
 *
 * Its own function for the same C2712 reason `collect_matches_guarded` is one, and it shares that
 * function's filter so there is one decision about which faults a photograph may carry on from.
 *
 * @param bytes Range to fingerprint, which this call dereferences.
 * @param faulted Set when the read was ended by a fault. Never cleared here.
 * @return The fingerprint, or zero when the read faulted — in which case it means nothing and the
 *         caller must mark the entry rather than store it.
 */
[[nodiscard]] std::uint32_t fingerprint_guarded(std::span<const std::byte> bytes,
                                                bool& faulted) noexcept {
    std::uint32_t taken = 0;
    __try {
        taken = probe::fingerprint(bytes);
    } __except (scan_fault_filter(GetExceptionCode())) {
        faulted = true;
        taken = 0;
    }
    return taken;
}

/** What a region-level photograph has taken so far, carried through the sweep as its context. */
struct RegionPhotograph {
    std::span<probe::RegionFingerprint> entries{};
    std::size_t count{};
    std::size_t bytes{};
    std::size_t unreadable{};
    /** Set when the table ran out before the walk did, which is what stops the walk. */
    bool full{};
};

/**
 * Fingerprints one kept region, and stops the walk when there is nowhere left to put one.
 *
 * @param context The `RegionPhotograph` the sweep is carrying.
 * @param region A committed, private, readable region.
 * @return True while the table still has room.
 */
[[nodiscard]] bool fingerprint_region(void* context, const probe::Region& region) noexcept {
    auto* const shot = static_cast<RegionPhotograph*>(context);
    if (shot->count >= shot->entries.size()) {
        // Stopping here rather than dropping the region is what makes the photograph's bound
        // knowable: everything below the last entry was seen, and nothing above it was.
        shot->full = true;
        return false;
    }
    bool faulted = false;
    const std::uint32_t taken =
        fingerprint_guarded(std::span(probe::as_byte_pointer(region.base), region.size), faulted);
    shot->entries[shot->count] = probe::RegionFingerprint{region.base, region.size, taken, faulted};
    ++shot->count;
    shot->bytes += region.size;
    if (faulted) {
        ++shot->unreadable;
    }
    return true;
}

/**
 * Walks the heap and fingerprints every region it keeps.
 * @param into Table receiving the fingerprints.
 * @param shot Receives what was taken.
 * @return What the sweep covered, and why it stopped.
 */
[[nodiscard]] probe::HeapSweep take_regions(std::span<probe::RegionFingerprint> into,
                                            RegionPhotograph& shot) noexcept {
    shot = RegionPhotograph{into, 0, 0, 0, false};
    return probe::sweep_heap(&fingerprint_region, &shot);
}

/**
 * @param shot Photograph just taken.
 * @param complete Whether every region the walk found got an entry.
 * @return The first address the photograph does not cover, which is every address when it covers
 *         the whole walk.
 */
[[nodiscard]] std::uintptr_t photograph_limit(const RegionPhotograph& shot,
                                              bool complete) noexcept {
    if (complete) {
        return ~static_cast<std::uintptr_t>(0);
    }
    if (shot.count == 0) {
        return 0;
    }
    const probe::RegionFingerprint& last = shot.entries[shot.count - 1];
    return last.base + last.size;
}

/** What a page-level photograph, or a page-level comparison, got through. */
struct PageWalk {
    std::size_t count{};
    std::size_t bytes{};
    std::size_t unreadable{};
    /** Set when the table ran out before the region did. */
    bool full{};
    /** Set when the time budget ran out before the region did. */
    bool timedOut{};
    /** Comparison only: pages whose fingerprints differ, and pages whose fingerprints agree. */
    std::size_t changed{};
    std::size_t unchanged{};
};

/**
 * Fingerprints one region a page at a time, into the page table.
 *
 * The budget is the heap sweep's, deliberately and not by omission: this runs on the same console
 * queue, on the same thread, with the same consumer waiting out the same ten-second timeout at the
 * other end, so a second number would be a second thing to keep true. What differs is where it is
 * read — once per page rather than between regions — so this command overruns its budget by one
 * page where the sweep overruns by a whole region.
 *
 * @param region Region to photograph, already queried and readable.
 * @param walk Receives what was fingerprinted.
 */
void take_pages(const probe::Region& region, PageWalk& walk) noexcept {
    walk = PageWalk{};
    const std::uint64_t started = GetTickCount64();
    for (std::size_t offset = 0; offset < region.size; offset += probe::kPageBytes) {
        if (walk.count >= probe::kWatchPageCapacity) {
            walk.full = true;
            return;
        }
        const std::size_t remaining = region.size - offset;
        const std::size_t width = remaining < probe::kPageBytes ? remaining : probe::kPageBytes;
        bool faulted = false;
        g_pageHashes[walk.count] = fingerprint_guarded(
            std::span(probe::as_byte_pointer(region.base + offset), width), faulted);
        mark_page_unreadable(walk.count, faulted);
        if (faulted) {
            ++walk.unreadable;
        }
        ++walk.count;
        walk.bytes += width;
        // Asked after a page rather than before it, so a photograph always covers something, and
        // only where there is more to do, so a region that ends exactly on the budget is not
        // reported as one that was cut short.
        if (width < remaining && GetTickCount64() - started >= probe::kMaxHeapSweepMilliseconds) {
            walk.timedOut = true;
            return;
        }
    }
}

/**
 * Fingerprints one region a page at a time and compares each page with the stored photograph.
 *
 * Streamed rather than photographed and then compared, because the page table is the largest thing
 * this module holds and a second one would double it to say nothing new: a page's counterpart is
 * the entry at the same index, so there is nothing to search for and nothing to keep.
 *
 * @param region Region to compare, already checked to be the region that was photographed.
 * @param changed Receives the addresses of the changed pages, as many as fit.
 * @param walk Receives what was compared.
 */
void compare_pages(const probe::Region& region,
                   std::span<std::uintptr_t> changed,
                   PageWalk& walk) noexcept {
    walk = PageWalk{};
    std::size_t written = 0;
    const std::uint64_t started = GetTickCount64();
    for (std::size_t index = 0; index < g_watch.count; ++index) {
        const std::size_t offset = index * probe::kPageBytes;
        const std::size_t remaining = region.size - offset;
        const std::size_t width = remaining < probe::kPageBytes ? remaining : probe::kPageBytes;
        bool faulted = false;
        const std::uint32_t taken = fingerprint_guarded(
            std::span(probe::as_byte_pointer(region.base + offset), width), faulted);
        ++walk.count;
        walk.bytes += width;
        if (faulted || page_unreadable(index)) {
            // Either photograph failing to read the page leaves nothing to compare, and a page
            // that was never read is not a page that did not change.
            ++walk.unreadable;
        } else if (taken != g_pageHashes[index]) {
            if (written < changed.size()) {
                changed[written] = region.base + offset;
                ++written;
            }
            ++walk.changed;
        } else {
            ++walk.unchanged;
        }
        if (index + 1 < g_watch.count
            && GetTickCount64() - started >= probe::kMaxHeapSweepMilliseconds) {
            walk.timedOut = true;
            return;
        }
    }
}

/**
 * Records how much of one comparison landed in the list `from` walks.
 *
 * The addresses themselves are written straight into `g_changed` by the comparison, so there is
 * nothing here to copy: what this settles is how many of them are readable and whether the count
 * they came from was larger.
 *
 * @param total Addresses the comparison found, which may be more than the list can hold.
 * @param mode Granularity the comparison was made at.
 */
void store_changed(std::size_t total, WatchMode mode) noexcept {
    g_changedListed = total < g_changed.size() ? total : g_changed.size();
    g_changedTotal = total;
    g_changedMode = mode;
}

/**
 * Drops the stored comparison whole.
 *
 * The mode alone is what `read_changed_window` gates on, so clearing it would be enough to make
 * the counters unreachable. They are cleared anyway: a reader of this state should not have to
 * work out which of three fields is the one that means "there is nothing here".
 */
void forget_changed() noexcept {
    g_changedListed = 0;
    g_changedTotal = 0;
    g_changedMode = WatchMode::none;
}

/**
 * Adds one window of the stored list, and the two rows that say how far it runs.
 *
 * @param output Result to append to.
 * @param from Index of the first address to report.
 * @return Addresses reported, which is zero at or past the end of the list.
 */
[[nodiscard]] std::size_t add_changed_window(entry::Result& output, std::size_t from) noexcept {
    // The count and the length are separate rows because they answer different questions: how much
    // moved, and how much of that a caller can still read. They agree until a page-level
    // comparison outruns the list.
    static_cast<void>(entry::add_row(
        output, "listed", integer_value(static_cast<std::int64_t>(g_changedListed))));
    std::size_t reported = 0;
    while (reported < kMaxWatchReported && from + reported < g_changedListed) {
        static_cast<void>(
            entry::add_row(output,
                           kChangedKeys[reported],
                           integer_value(static_cast<std::int64_t>(g_changed[from + reported]))));
        ++reported;
    }
    return reported;
}

/**
 * @param mode Granularity to name.
 * @return The word the `mode` row carries, which is what tells a caller which answer it is reading.
 */
[[nodiscard]] std::string_view watch_mode_name(WatchMode mode) noexcept {
    switch (mode) {
    case WatchMode::regions:
        return "regions";
    case WatchMode::pages:
        return "pages";
    case WatchMode::none:
        break;
    }
    return "none";
}

/** Fingerprints every private region and keeps the result as the photograph to compare against. */
void watch_regions(entry::Result& output) noexcept {
    RegionPhotograph shot{};
    const probe::HeapSweep sweep = take_regions(g_photographed, shot);
    // The table filling is what makes the visitor stop the walk, so `halted` already carries it
    // and testing `shot.full` here as well would be testing the same fact twice. What `full` is
    // for is the sentence below: a caller whose table filled and a caller whose sweep hit its own
    // ceiling need different corrections, and only one of them is about this command.
    const bool complete = sweep.status == probe::SweepStatus::completed;

    // A new photograph makes the last comparison a statement about a baseline that is gone.
    forget_changed();
    g_watch = Watch{};
    g_watch.mode = WatchMode::regions;
    g_watch.count = shot.count;
    g_watch.bytes = shot.bytes;
    g_watch.unreadable = shot.unreadable;
    g_watch.complete = complete;
    g_watch.limit = photograph_limit(shot, complete);

    static_cast<void>(entry::add_row(output, "mode", text_value(watch_mode_name(g_watch.mode))));
    static_cast<void>(
        entry::add_row(output, "regions", integer_value(static_cast<std::int64_t>(shot.count))));
    static_cast<void>(
        entry::add_row(output, "bytes", integer_value(static_cast<std::int64_t>(shot.bytes))));
    // Beside the count rather than folded into it: a region with no fingerprint is one the next
    // comparison can say nothing about, and a caller reading only the count would not know it.
    static_cast<void>(entry::add_row(
        output, "unreadable", integer_value(static_cast<std::int64_t>(shot.unreadable))));
    static_cast<void>(entry::add_row(output, "photographed_all", boolean_value(complete)));

    if (!complete) {
        // A photograph that stops short is kept, because a bounded baseline is worth having and
        // the next comparison trims itself to the same bound. What it must not do is look like a
        // photograph of the heap: the regions above the bound would come back as freed.
        output.status = entry::Status::failed;
        set_summary_line(output,
                         shot.full
                             ? "Fingerprinted %zu private regions, which is the whole table, and "
                               "stopped at 0x%016llX. mem.changed compares below that only."
                             : "The walk stopped after %zu private regions, at 0x%016llX. It is "
                               "kept, and mem.changed compares below that address only.",
                         shot.count,
                         static_cast<unsigned long long>(g_watch.limit));
        return;
    }
    output.status = entry::Status::ok;
    set_summary_line(output,
                     shot.unreadable == 0
                         ? "Fingerprinted %zu private regions, %zu bytes. Let the state change, "
                           "then mem.changed reports which of them moved."
                         : "Fingerprinted %zu private regions, %zu bytes, some of which could not "
                           "be read and carry no fingerprint. mem.changed reports what moved.",
                     shot.count,
                     shot.bytes);
}

/** Fingerprints the pages of the region holding one address, and keeps that as the photograph. */
void watch_pages(std::uintptr_t address, entry::Result& output) noexcept {
    probe::Region region{};
    if (!probe::query_region(address, region) || !region.readable) {
        // Refused rather than failed: nothing is wrong with the request, the memory is simply not
        // there to be photographed. The region rows say which of the two it was.
        output.status = entry::Status::refused;
        // The mode row rides on every other answer these two commands give, and this is the one a
        // caller who mistyped an address meets, so leaving it off here would drop the row exactly
        // where a confused reader is looking for it. `none` is the truth: nothing was stored.
        static_cast<void>(
            entry::add_row(output, "mode", text_value(watch_mode_name(WatchMode::none))));
        static_cast<void>(report_region(output, address));
        set_summary_line(output,
                         "Nothing readable is mapped at 0x%016llX, so it has no pages to "
                         "fingerprint. Nothing was photographed.",
                         static_cast<unsigned long long>(address));
        return;
    }

    PageWalk walk{};
    take_pages(region, walk);
    const bool complete = !walk.full && !walk.timedOut;

    forget_changed();
    g_watch = Watch{};
    g_watch.mode = WatchMode::pages;
    g_watch.count = walk.count;
    g_watch.bytes = walk.bytes;
    g_watch.unreadable = walk.unreadable;
    g_watch.complete = complete;
    g_watch.regionBase = region.base;
    g_watch.regionSize = region.size;

    static_cast<void>(entry::add_row(output, "mode", text_value(watch_mode_name(g_watch.mode))));
    add_address_rows(output, "region_base", "region_base_hex", region.base);
    static_cast<void>(entry::add_row(
        output, "region_size", integer_value(static_cast<std::int64_t>(region.size))));
    static_cast<void>(
        entry::add_row(output, "pages", integer_value(static_cast<std::int64_t>(walk.count))));
    static_cast<void>(
        entry::add_row(output, "bytes", integer_value(static_cast<std::int64_t>(walk.bytes))));
    static_cast<void>(entry::add_row(
        output, "unreadable", integer_value(static_cast<std::int64_t>(walk.unreadable))));
    static_cast<void>(entry::add_row(output, "photographed_all", boolean_value(complete)));

    if (!complete) {
        output.status = entry::Status::failed;
        // The two ways it can stop short ask for different corrections: one is a region larger
        // than the table, which nothing the caller types will change, and one is time, which a
        // second photograph of the same region may well clear.
        set_summary_line(output,
                         walk.timedOut ? "Fingerprinted %zu of the region's pages before the time "
                                         "budget ran out. It is kept, and covers only those."
                                       : "Fingerprinted %zu pages, which is the whole table. The "
                                         "rest of the region is not in the photograph.",
                         walk.count);
        return;
    }
    output.status = entry::Status::ok;
    set_summary_line(output,
                     "Fingerprinted %zu pages of the region at 0x%016llX. Let the state change, "
                     "then mem.changed reports which of them moved.",
                     walk.count,
                     static_cast<unsigned long long>(region.base));
}

/** Photographs the heap, or one region of it, and keeps that photograph for `mem.changed`. */
void run_watch(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    if (arguments.empty()) {
        watch_regions(output);
        return;
    }
    std::uintptr_t address = 0;
    if (!read_address_argument(arguments[0], output, address)) {
        return;
    }
    watch_pages(address, output);
}

/** Reports which regions moved since the photograph, without replacing it. */
void changed_regions(entry::Result& output) noexcept {
    RegionPhotograph shot{};
    const probe::HeapSweep sweep = take_regions(g_current, shot);
    // `halted` is what a filled table produces, exactly as in `watch_regions`, so testing
    // `shot.full` beside the status would test the same fact twice. Unlike there, nothing here
    // needs to tell the two apart afterwards, so `full` is not read at all on this path.
    const bool freshComplete = sweep.status == probe::SweepStatus::completed;
    const std::uintptr_t freshLimit = photograph_limit(shot, freshComplete);
    // Neither photograph can speak for the address space above where it stopped, so the
    // comparison is trimmed to the lower of the two bounds. Without this, every region above a
    // truncated photograph's bound would be reported as one the game had freed.
    const std::uintptr_t limit = freshLimit < g_watch.limit ? freshLimit : g_watch.limit;
    const std::span<const probe::RegionFingerprint> before{g_photographed.data(), g_watch.count};
    const std::span<const probe::RegionFingerprint> after{g_current.data(), shot.count};

    // Written straight into the list `from` walks rather than into a window of it: the whole point
    // of keeping the comparison is that a caller can read past the seven rows a result carries.
    const probe::WatchDelta delta =
        probe::compare_regions(before.first(probe::fingerprints_below(before, limit)),
                               after.first(probe::fingerprints_below(after, limit)),
                               g_changed);
    const std::size_t compared = delta.unchanged + delta.changed;
    const std::size_t differences = delta.changed + delta.added + delta.removed + delta.resized;
    const bool comparedAll = g_watch.complete && freshComplete && delta.unknown == 0;
    store_changed(delta.changed, WatchMode::regions);

    // Eight rows here, one more inside `add_changed_window` for the list's length, and the window
    // itself. `add_row` drops what does not fit *silently*, so a tenth accounting row added later
    // would delete `changed_6` and nothing would say so. This is the line that stops it.
    static constexpr std::size_t kAccountingRows = 8;
    static_assert(kAccountingRows + 1 + kMaxWatchReported <= entry::kRowCapacity,
                  "a region comparison must not report more rows than a result carries");
    static_cast<void>(entry::add_row(output, "mode", text_value(watch_mode_name(g_watch.mode))));
    static_cast<void>(
        entry::add_row(output, "changed", integer_value(static_cast<std::int64_t>(delta.changed))));
    static_cast<void>(entry::add_row(
        output, "unchanged", integer_value(static_cast<std::int64_t>(delta.unchanged))));
    // Three ways the map itself moved, apart from each other and apart from `changed`. A caller
    // told only that something differed would go hunting for a difference in bytes that were
    // never there to differ.
    static_cast<void>(
        entry::add_row(output, "added", integer_value(static_cast<std::int64_t>(delta.added))));
    static_cast<void>(
        entry::add_row(output, "removed", integer_value(static_cast<std::int64_t>(delta.removed))));
    static_cast<void>(
        entry::add_row(output, "resized", integer_value(static_cast<std::int64_t>(delta.resized))));
    static_cast<void>(
        entry::add_row(output, "unknown", integer_value(static_cast<std::int64_t>(delta.unknown))));
    static_cast<void>(entry::add_row(output, "compared_all", boolean_value(comparedAll)));
    // Nine accounting rows and seven addresses is exactly `kRowCapacity`, which is why these ship
    // in decimal without their `_hex` twins — the same trade `mem.scan_heap` makes, and for the
    // same reason: decimal is the form that goes straight back into another command.
    static_cast<void>(add_changed_window(output, 0));

    if (differences == 0) {
        if (!comparedAll) {
            // Absence over part of the heap is not absence, exactly as it is not for a sweep cut
            // short. The control this command exists to provide has to mean something.
            //
            // Two different things make a comparison incomplete and they need different
            // sentences. An earlier revision printed one count for both, `unknown + resized`,
            // whose second term is provably zero on this branch — `resized` counts toward
            // `differences`, so reaching here means it is zero — and whose first is zero whenever
            // the incompleteness came from a truncated photograph instead. That sentence could
            // therefore read "but 0 could not be compared", which contradicts itself in exactly
            // the case it exists for.
            output.status = entry::Status::failed;
            if (delta.unknown != 0) {
                set_summary_line(output,
                                 "Nothing moved in the %zu regions compared, but %zu could not be "
                                 "read, so this is not an answer about the whole heap.",
                                 compared,
                                 delta.unknown);
                return;
            }
            set_summary_line(output,
                             "Nothing moved in the %zu regions compared, but the comparison stops "
                             "at 0x%016llX, so it says nothing about the heap above that.",
                             compared,
                             static_cast<unsigned long long>(limit));
            return;
        }
        // Nothing moving is a fact about the process rather than a failure of the command, and it
        // is the control the whole method rests on, so it gets the status `mem.scan_heap` gives an
        // honest absence rather than being folded in with an answer.
        output.status = entry::Status::refused;
        set_summary_line(output,
                         "Nothing moved in the %zu regions compared. The photograph is kept, so "
                         "this is a control you can repeat.",
                         compared);
        return;
    }
    output.status = entry::Status::ok;
    set_summary_line(output,
                     delta.changed != 0
                         ? "%zu of the %zu regions in both photographs moved. mem.watch on one of "
                           "the addresses below descends into that region's pages."
                         : "No region's contents moved, but the map did: see added, removed and "
                           "resized. %zu changed, of %zu compared.",
                     delta.changed,
                     compared);
}

/** Reports which pages of the photographed region moved, without replacing the photograph. */
void changed_pages(entry::Result& output) noexcept {
    probe::Region region{};
    if (!probe::query_region(g_watch.regionBase, region) || !region.readable
        || region.base != g_watch.regionBase || region.size != g_watch.regionSize) {
        // A region that changed base or size is not the region that was photographed, and its
        // pages are not the pages that were fingerprinted. Comparing them would compare two
        // different spans of memory and call the result a change.
        output.status = entry::Status::refused;
        static_cast<void>(
            entry::add_row(output, "mode", text_value(watch_mode_name(WatchMode::pages))));
        add_address_rows(output, "region_base", "region_base_hex", g_watch.regionBase);
        set_summary_line(output,
                         "The region at 0x%016llX is not the one photographed: it is gone, or its "
                         "base or size changed. Run mem.watch on it again.",
                         static_cast<unsigned long long>(g_watch.regionBase));
        return;
    }

    PageWalk walk{};
    compare_pages(region, g_changed, walk);
    const bool comparedAll = g_watch.complete && !walk.timedOut && walk.unreadable == 0;
    store_changed(walk.changed, WatchMode::pages);

    static_cast<void>(entry::add_row(output, "mode", text_value(watch_mode_name(g_watch.mode))));
    add_address_rows(output, "region_base", "region_base_hex", region.base);
    static_cast<void>(
        entry::add_row(output, "changed", integer_value(static_cast<std::int64_t>(walk.changed))));
    static_cast<void>(entry::add_row(
        output, "unchanged", integer_value(static_cast<std::int64_t>(walk.unchanged))));
    static_cast<void>(entry::add_row(
        output, "unknown", integer_value(static_cast<std::int64_t>(walk.unreadable))));
    static_cast<void>(entry::add_row(output, "compared_all", boolean_value(comparedAll)));
    static_cast<void>(add_changed_window(output, 0));

    if (walk.changed == 0) {
        if (!comparedAll) {
            output.status = entry::Status::failed;
            set_summary_line(output,
                             "No page moved among the %zu compared, but the comparison did not "
                             "cover the whole region, so it is not an answer about all of it.",
                             walk.count);
            return;
        }
        output.status = entry::Status::refused;
        set_summary_line(output,
                         "No page moved among the %zu compared. The photograph is kept, so this "
                         "is a control you can repeat.",
                         walk.count);
        return;
    }
    output.status = entry::Status::ok;
    set_summary_line(output,
                     "%zu of %zu pages moved in the region at 0x%016llX. mem.read at one of the "
                     "addresses below shows what is in it.",
                     walk.changed,
                     walk.count,
                     static_cast<unsigned long long>(region.base));
}

/**
 * Reports one window of the list the last comparison produced, without comparing again.
 *
 * @param value The `from` argument, already read as an integer.
 * @param output Result to fill.
 */
void read_changed_window(const entry::Value& value, entry::Result& output) noexcept {
    if (value.integer < 0) {
        output.status = entry::Status::outOfRange;
        entry::set_summary(output, "An index into the list is zero or more.");
        return;
    }
    if (g_changedMode == WatchMode::none) {
        // Told apart from "nothing has been photographed": a caller here may well hold a
        // photograph and simply not have compared against it yet, or have replaced it since.
        output.status = entry::Status::refused;
        static_cast<void>(
            entry::add_row(output, "mode", text_value(watch_mode_name(WatchMode::none))));
        entry::set_summary(output,
                           "No comparison is stored. Run mem.changed with no argument first; "
                           "mem.watch clears the last one.");
        return;
    }
    const auto from = static_cast<std::size_t>(value.integer);
    static_cast<void>(entry::add_row(output, "mode", text_value(watch_mode_name(g_changedMode))));
    static_cast<void>(entry::add_row(
        output, "changed", integer_value(static_cast<std::int64_t>(g_changedTotal))));
    static_cast<void>(entry::add_row(output, "from", integer_value(value.integer)));
    const std::size_t reported = add_changed_window(output, from);
    if (reported == 0) {
        output.status = entry::Status::refused;
        set_summary_line(output,
                         "The list holds %zu addresses, so there is nothing at index %zu.",
                         g_changedListed,
                         from);
        return;
    }
    output.status = entry::Status::ok;
    set_summary_line(output,
                     "Addresses %zu to %zu of the %zu the last comparison kept. Nothing was "
                     "photographed to answer this.",
                     from,
                     (from + reported) - 1,
                     g_changedListed);
}

/** Reports what moved since the last photograph, in the granularity that photograph was taken at.
 */
void run_changed(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    if (!arguments.empty()) {
        read_changed_window(arguments[0], output);
        return;
    }
    switch (g_watch.mode) {
    case WatchMode::regions:
        changed_regions(output);
        return;
    case WatchMode::pages:
        changed_pages(output);
        return;
    case WatchMode::none:
        break;
    }
    // Its own state rather than an empty comparison: an empty table compared against the heap
    // would report every region as new, which is a busy way of saying nothing was photographed.
    output.status = entry::Status::refused;
    static_cast<void>(entry::add_row(output, "mode", text_value(watch_mode_name(WatchMode::none))));
    entry::set_summary(output,
                       "Nothing has been photographed yet. Run mem.watch, let the state change, "
                       "then ask again.");
}

/**
 * Reports what the write gate found when it refused, rather than only that it refused.
 *
 * The mirror of `report_region` on the read path, and it exists for the same reason: the gate is
 * all-or-nothing, so a field that ends near a section boundary makes an otherwise reasonable write
 * fail outright, and without these rows the caller cannot tell "nothing is mapped" from "you asked
 * for two bytes too many" from "the image marks this section read-only". Those need three
 * different corrections.
 *
 * @param output Result to append the region and section rows to.
 * @param address Address the caller asked about.
 * The two section rows carry the table's **own** bits rather than this command's decision about
 * them, so neither row can drift from the name it is published under. A packed image routinely
 * carries a section that is both writable and executable; publishing the decision as
 * `section_writable` would report `false` there while the image's write bit reads true.
 *
 * @param mapped Set when a region was described at all.
 * @param sectionName Receives the section holding the address, empty when none does.
 * @param sectionAcceptsWrite Receives whether this command may write in that section at all.
 * @return Bytes writable from `address`, which is zero when nothing there may be written.
 */
[[nodiscard]] std::size_t report_write_region(entry::Result& output,
                                              std::uintptr_t address,
                                              bool& mapped,
                                              std::string_view& sectionName,
                                              bool& sectionAcceptsWrite) noexcept {
    mapped = false;
    sectionName = {};
    sectionAcceptsWrite = false;

    probe::Region region{};
    if (!probe::query_region(address, region)) {
        return 0;
    }
    mapped = true;
    add_address_rows(output, "region_base", "region_base_hex", region.base);
    add_address_rows(output, "region_end", "region_end_hex", region.base + region.size);
    static_cast<void>(entry::add_row(output, "region_writable", boolean_value(region.writable)));

    std::size_t writable = 0;
    if (region.writable && address >= region.base && address - region.base < region.size) {
        writable = region.size - (address - region.base);
    }

    // Inside the image the section table is the binding account of what may be written, so the
    // span it allows is what a caller can act on, however far the region happens to run — and an
    // address inside the image that is in no section at all is writable for zero bytes, not for
    // the rest of the region. The headers and the inter-section padding land there, and reporting
    // a region-sized span for them would invite a caller to shorten a write that can never fit.
    probe::MainImage image{};
    const bool insideImage =
        probe::main_image(image) && address >= image.base && address - image.base < image.size;
    if (!insideImage) {
        // Outside the image an executable mapping is refused whatever its length, so the bytes a
        // caller could have written there is none. Reporting a region-sized span for a Detours
        // trampoline would invite a shortening that never helps, and would disagree with what the
        // identical case inside the image already reports.
        return region.executable ? 0 : writable;
    }

    probe::ImageSections sections{};
    const probe::ImageSection* const landed =
        probe::main_image_sections(sections) ? section_of(sections, address) : nullptr;
    if (landed == nullptr) {
        return 0;
    }
    sectionName = std::string_view{landed->name.data(), landed->nameLength};
    sectionAcceptsWrite = landed->writable && !landed->executable;
    static_cast<void>(entry::add_row(output, "section", text_value(sectionName)));
    static_cast<void>(entry::add_row(output, "section_writable", boolean_value(landed->writable)));
    static_cast<void>(
        entry::add_row(output, "section_executable", boolean_value(landed->executable)));
    if (!sectionAcceptsWrite) {
        return 0;
    }
    const std::size_t inSection = landed->size - (address - landed->base);
    return inSection < writable ? inSection : writable;
}

/**
 * Reports a refused write, naming its cause and what the gate saw.
 * @param output Result to fill.
 * @param status Refusal, which must not be `ok`.
 * @param address Address the caller asked about.
 */
void report_write_failure(entry::Result& output,
                          probe::WriteStatus status,
                          std::uintptr_t address) noexcept {
    switch (status) {
    case probe::WriteStatus::emptyRange:
    case probe::WriteStatus::tooLarge:
        // Neither can arrive from the console — `parse_bytes` refuses an empty run and anything
        // past the capacity before this is reached. They are handled so the mapping stays total.
        output.status = entry::Status::outOfRange;
        set_summary_line(
            output, "Between 1 and %zu bytes may be written in one call.", probe::kMaxWriteBytes);
        return;
    case probe::WriteStatus::failed:
        output.status = entry::Status::failed;
        set_summary_line(output,
                         "Windows refused the store at 0x%016llX after the gate allowed it, which "
                         "means the mapping changed underneath. Nothing was written.",
                         static_cast<unsigned long long>(address));
        return;
    case probe::WriteStatus::executable:
    case probe::WriteStatus::outsideDataSection:
    case probe::WriteStatus::unwritable:
    case probe::WriteStatus::ok:
        break;
    }

    output.status = entry::Status::refused;
    bool mapped = false;
    std::string_view sectionName{};
    bool sectionAcceptsWrite = false;
    const std::size_t writable =
        report_write_region(output, address, mapped, sectionName, sectionAcceptsWrite);
    static_cast<void>(entry::add_row(
        output, "writable_bytes", integer_value(static_cast<std::int64_t>(writable))));
    if (status == probe::WriteStatus::executable) {
        // Every refusal's last clause says the game was not changed, so every refusal's sentence
        // has to fit inside `kHelpCapacity` — a summary the console truncates loses exactly that.
        set_summary_line(output,
                         "0x%016llX is code: an executable section of the image, or an executable "
                         "mapping outside it. Nothing was written and the game is untouched.",
                         static_cast<unsigned long long>(address));
        return;
    }
    // A range that starts in a writable section and runs off its end is the write path's version
    // of the straddle refusal, and it deserves the read path's answer: how far the caller could
    // have gone. It arrives here as `outsideDataSection`, so the sentence is shared rather than
    // reached only from `unwritable`, or the commonest recoverable write refusal would be the one
    // case that did not say what to do about it.
    if (writable != 0) {
        set_summary_line(output,
                         "Only %zu bytes are writable from 0x%016llX. Nothing was written and the "
                         "game is untouched.",
                         writable,
                         static_cast<unsigned long long>(address));
        return;
    }
    // One sentence per cause, because each asks for a different correction: move the address,
    // shorten the write, or stop trying to write there at all.
    if (!mapped) {
        set_summary_line(output,
                         "Nothing is mapped at 0x%016llX. Nothing was written and the game is "
                         "untouched.",
                         static_cast<unsigned long long>(address));
        return;
    }
    if (!sectionName.empty() && !sectionAcceptsWrite) {
        set_summary_line(output,
                         "The image marks the section holding 0x%016llX read-only. Nothing was "
                         "written and the game is untouched.",
                         static_cast<unsigned long long>(address));
        return;
    }
    // Tested only once no section has been named, so this sentence can never deny the existence
    // of a section the rows beside it just reported. That is what it did before: a straddle is
    // classified before a section's bits are read, so a range running off .rdata arrived here
    // with `section = .rdata` in its own rows and a sentence saying there was no section.
    if (status == probe::WriteStatus::outsideDataSection && sectionName.empty()) {
        set_summary_line(output,
                         "0x%016llX is in the image but in no one section of it: the headers, or "
                         "the padding between two. Nothing was written and the game is "
                         "untouched.",
                         static_cast<unsigned long long>(address));
        return;
    }
    set_summary_line(output,
                     "The pages at 0x%016llX are read-only. Nothing was written and the game is "
                     "untouched.",
                     static_cast<unsigned long long>(address));
}

/** Stores a bounded run of bytes at an address, through the write gate. */
void run_write(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    std::uintptr_t address = 0;
    if (!read_address_argument(arguments[0], output, address)) {
        return;
    }
    const std::string_view text{arguments[1].text.data(), arguments[1].textLength};
    std::array<std::byte, probe::kMaxWriteBytes> bytes{};
    std::size_t count = 0;
    const probe::ByteTextStatus parsed = probe::parse_bytes(text, bytes, count);
    if (parsed != probe::ByteTextStatus::ok) {
        output.status = entry::Status::badArgument;
        entry::set_summary(output, byte_complaint(parsed));
        return;
    }

    const probe::WriteStatus status = probe::write(address, std::span(bytes).first(count));
    if (status != probe::WriteStatus::ok) {
        report_write_failure(output, status, address);
        return;
    }
    add_address_rows(output, "address", "address_hex", address);
    static_cast<void>(
        entry::add_row(output, "count", integer_value(static_cast<std::int64_t>(count))));
    static_cast<void>(entry::add_row(output, "bytes", text_value(text)));
    set_summary_line(output,
                     "Wrote %zu bytes at 0x%016llX. Read it back to see what the game made of it.",
                     count,
                     static_cast<unsigned long long>(address));
    output.status = entry::Status::ok;
}

/** Decodes a RIP-relative operand into the absolute address it names. */
void run_resolve(std::span<const entry::Value> arguments, entry::Result& output) noexcept {
    std::uintptr_t address = 0;
    if (!read_address_argument(arguments[0], output, address)) {
        return;
    }

    std::array<std::byte, probe::kDisplacementBytes> operand{};
    const probe::ReadStatus status = probe::read(address, operand.size(), operand);
    if (status != probe::ReadStatus::ok) {
        report_read_failure(output, status, address);
        return;
    }

    // The displacement is decoded out of the copy the read already took, and only the arithmetic
    // uses the game's addresses, so this command never dereferences a pointer the caller supplied.
    const std::uintptr_t nextInstruction = address + probe::kDisplacementBytes;
    const std::uintptr_t target = probe::as_address(
        patterns::resolve_relative(operand.data(), probe::as_byte_pointer(nextInstruction)));

    add_address_rows(output, "target", "target_hex", target);
    static_cast<void>(entry::add_row(
        output, "next_instruction", integer_value(static_cast<std::int64_t>(nextInstruction))));
    // Whether the answer points anywhere real is the first thing a caller wants to know: a
    // displacement decoded from the wrong offset lands somewhere nothing maps.
    static_cast<void>(
        entry::add_row(output, "target_readable", boolean_value(probe::readable(target, 1))));
    set_summary_line(output,
                     "The operand at 0x%016llX names 0x%016llX, taking the instruction to end "
                     "4 bytes later.",
                     static_cast<unsigned long long>(address),
                     static_cast<unsigned long long>(target));
    output.status = entry::Status::ok;
}

} // namespace

/** Publishes the memory primitives as console commands. */
bool initialize() noexcept {
    registry::Descriptor module{};
    module.name = "mem.module";
    module.help = "Reports where the game's own image is mapped. Without its base an absolute "
                  "address means nothing from one launch to the next.";
    module.kind = registry::Kind::command;
    module.invoke = &run_module;

    registry::Descriptor dump{};
    dump.name = "mem.read";
    dump.help = "Dumps memory as hexdump rows, one row key per address. An unreadable range is "
                "refused with a status rather than read.";
    dump.kind = registry::Kind::command;
    dump.arguments = kReadArguments;
    dump.invoke = &run_read;

    registry::Descriptor scan{};
    scan.name = "mem.scan";
    scan.help = "Searches the main image's executable sections for a signature, written as up to "
                "four parts, and reports the match with its offset from the image base.";
    scan.kind = registry::Kind::command;
    scan.arguments = kScanArguments;
    scan.invoke = &run_scan;

    registry::Descriptor scanData{};
    scanData.name = "mem.scan_data";
    scanData.help = "Searches the main image's readable non-executable sections: .data, .rdata "
                    "and the rest. Static data only; the heap is not searched, so a live object "
                    "needs a global pointing at it.";
    scanData.kind = registry::Kind::command;
    scanData.arguments = kScanArguments;
    scanData.invoke = &run_scan_data;

    registry::Descriptor scanHeap{};
    scanHeap.name = "mem.scan_heap";
    scanHeap.help = "Searches the private memory the process committed for itself: heap, stacks, "
                    "arenas. The image is not swept, since mem.scan and mem.scan_data cover it. A "
                    "sweep stopped by its ceiling says so.";
    scanHeap.kind = registry::Kind::command;
    scanHeap.arguments = kScanArguments;
    scanHeap.invoke = &run_scan_heap;

    registry::Descriptor store{};
    store.name = "mem.write";
    store.help = "Stores bytes at an address. Refuses code, and refuses any section the image "
                 "marks read-only. Every call is logged with its address and its value.";
    store.kind = registry::Kind::command;
    store.arguments = kWriteArguments;
    store.invoke = &run_write;

    registry::Descriptor resolve{};
    resolve.name = "mem.resolve";
    resolve.help = "Decodes a RIP-relative displacement into the absolute address it names, "
                   "taking the instruction to end just past the 4-byte operand.";
    resolve.kind = registry::Kind::command;
    resolve.arguments = kResolveArguments;
    resolve.invoke = &run_resolve;

    registry::Descriptor watch{};
    watch.name = "mem.watch";
    // The last clause is advice, not description, and it is here because it is the one thing a
    // caller gets wrong: a region-level comparison of this game answers in 1.4 s and reports ~270
    // regions changed with nothing touched, while one region's pages answer in 27 ms with three.
    watch.help = "Fingerprints every private region the game committed and keeps that photograph. "
                 "Given an address it fingerprints one region's pages instead: far cheaper, far "
                 "quieter, so descend early.";
    watch.kind = registry::Kind::command;
    watch.arguments = kWatchArguments;
    watch.invoke = &run_watch;

    registry::Descriptor changed{};
    changed.name = "mem.changed";
    changed.help = "Reports what moved since the last mem.watch: which regions, or which pages of "
                   "one region. The photograph is kept, so asking twice repeats the question. An "
                   "index reads further down the list.";
    changed.kind = registry::Kind::command;
    changed.arguments = kChangedArguments;
    changed.invoke = &run_changed;

    const std::array entries{
        module, dump, scan, scanData, scanHeap, resolve, store, watch, changed};
    return registry::register_entries(entries) == registry::RegistrationResult::registered;
}

/** Removes the memory entries. */
void shutdown() noexcept {
    static_cast<void>(registry::unregister_prefix(kPrefix));
}

} // namespace sunrise::client::memory::console
