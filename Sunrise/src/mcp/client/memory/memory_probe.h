#pragma once

// Reads and writes the live process safely: every byte this module hands back, and every byte it
// stores, has first been checked against the region Windows says it lives in. Nothing here reaches
// an address a caller named without that check, because a primitive an investigator drives from
// the console must never be able to bring the game down.
//
// Two functions are arithmetic over a span the caller already holds rather than a reach for an
// address — `format_row` and `fingerprint` — and neither checks anything. Whether that span may be
// read is the caller's question, not this module's, and `memory_console.cpp` is where the one
// caller that hands over heap memory answers it, at length. Saying "nothing here reaches memory
// without a check" without that clause would be a promise this file does not keep.
//
// The write gate is deliberately narrower than the read gate, and the difference is the point: a
// refused read costs a round trip, while a wrong write corrupts a process that keeps running and
// fails somewhere else. See `write` for what it refuses that `read` allows, and why.

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include "../../console/definition.h"
#include "../../../client/patterns/registry.h"

namespace sunrise::client::memory::probe {

/**
 * Bytes one hexdump row carries.
 *
 * Sixteen is the width every hexdump a reverse engineer has ever read uses, so an address ending
 * in `0` starts a row and an offset is read off the column. It also divides the result's row
 * budget evenly, which is what fixes the read size below.
 */
inline constexpr std::size_t kBytesPerRow = 16;

/**
 * Bytes one read may return.
 *
 * A `Result` carries `kRowCapacity` rows and a row carries `kBytesPerRow` bytes, so this is the
 * whole of what one invocation can report and not a number chosen separately. 256 bytes is also
 * the granularity an investigation into an unknown structure asks for: it covers an object header
 * and its first fields in one call, and a caller wanting more asks for the next 256.
 */
inline constexpr std::size_t kMaxReadBytes = kBytesPerRow * core::console::kRowCapacity;

/**
 * Characters one row's bytes occupy: two hex digits and one separator each, less the separator
 * the last byte does not need. That is 47, which fits inside the console's 64-byte text value —
 * the address cannot fit beside them, which is why a row splits into key and text.
 */
inline constexpr std::size_t kRowTextCapacity = (kBytesPerRow * 3) - 1;

/** Characters one address occupies: 16 hex digits, which is every bit of a 64-bit pointer. */
inline constexpr std::size_t kAddressTextCapacity = 16;

/**
 * Bytes one signature *token* may carry.
 *
 * A token is one space-free run inside a console text value, and a byte costs two characters. The
 * ceiling is the console parser's, not this module's: `parse_value` refuses a text token of
 * `kTextCapacity` characters or more, so 63 is the longest that can ever reach here, and 63 is
 * odd. 62 characters — 31 bytes — is therefore the real wall, and declaring anything above it
 * would advertise a size no caller could type and would send them a bare `outOfRange` from the
 * parser instead of one of this module's own complaints.
 */
inline constexpr std::size_t kMaxSignatureTokenBytes = 31;

// The declared capacity has to be reachable through the console, or a caller who types a token of
// exactly that size is refused by the parser before any of this module's advice is produced.
static_assert(kMaxSignatureTokenBytes * 2 < core::console::kTextCapacity);
// And it has to be the largest such size, or the capacity refuses a token the console allows.
static_assert((kMaxSignatureTokenBytes + 1) * 2 >= core::console::kTextCapacity);

/**
 * Tokens one signature may be written as.
 *
 * A console line carries one token per declared argument, so this is the console's own argument
 * capacity and not a number chosen here: declaring more would be a command the parser refuses to
 * assemble, and declaring fewer would leave usable width on the table.
 */
inline constexpr std::size_t kSignatureTokenCapacity = core::console::kArgumentCapacity;

/**
 * Bytes one whole signature may carry.
 *
 * One token stopped short of the repository's own signatures: `kTransportKind` is 56 bytes and
 * `kContentConfigTick` is 45, so neither could be typed at all, and a signature nobody can type is
 * a command nobody can use. Written across every argument the console carries, the ceiling becomes
 * four times the token's — comfortably past the longest signature this repository compiles, with
 * no new console machinery and no second parser.
 */
inline constexpr std::size_t kMaxSignatureBytes = kMaxSignatureTokenBytes * kSignatureTokenCapacity;

// The whole point of the widening: every signature this repository compiles has to be expressible.
static_assert(kMaxSignatureBytes >= 56);

/**
 * Bytes one write may carry.
 *
 * A write arrives as one space-free hex token, under the same console text ceiling a signature
 * token meets, so 31 bytes is what fits. It is deliberately *not* widened across four arguments
 * the way a signature is: a write is a hypothesis about one field — a flag, a count, a pointer, a
 * soid — and 31 bytes covers any of those with room to spare. A caller who wants to lay down more
 * than that is patching rather than testing, and this primitive is not the tool for it.
 */
inline constexpr std::size_t kMaxWriteBytes = (core::console::kTextCapacity - 1) / 2;

// Same reachability rule as the signature token, for the same reason and against the same parser.
static_assert(kMaxWriteBytes * 2 < core::console::kTextCapacity);
static_assert((kMaxWriteBytes + 1) * 2 >= core::console::kTextCapacity);

/** Bytes a RIP-relative displacement occupies, which is what `mem.resolve` reads. */
inline constexpr std::size_t kDisplacementBytes = 4;

/**
 * Bytes one heap sweep may search.
 *
 * Measured in orbit rather than guessed: the game held 3.91 GiB of committed private readable
 * memory over 1809 regions, and a sweep of all of it took 0.67 to 0.81 seconds. Eight gibibytes
 * is twice that, which is the headroom the measurement asks for — the same walk at the
 * character-select screen saw 2.91 GiB, so this figure moves by a gigabyte with what the game has
 * loaded, and a destination is heavier than orbit.
 *
 * It is a guard against a map that has run away, not a budget this game is expected to spend: a
 * ceiling this game's own heap could reach would cut the largest arena — one region of 1051 MiB —
 * out of every answer, and a signature nobody searched for is indistinguishable from one that is
 * not there. What bounds the stall is the time budget below, not this.
 */
inline constexpr std::size_t kMaxHeapSweepBytes = 8ULL * 1024 * 1024 * 1024;

/**
 * Milliseconds one heap sweep may spend before it stops where it stands.
 *
 * The byte ceiling bounds the work and not the time, and the difference was measured on the
 * running game: the same 3.91 GiB took 0.67 s for a signature whose first exact byte was `DE` and
 * **29.4 s** for one whose first exact byte was `00`. The scanner searches for that first byte and
 * tests the rest at every hit, so a byte the heap is full of costs forty times a byte it is not.
 * The game's own one-second ticker recorded a 30.75-second gap across that sweep: the console
 * queue drains on a game thread, so the whole process stopped, not just the console.
 *
 * The budget is read between regions and never inside one, so a sweep that enters a large region
 * just under it overruns by whatever that region still owes: 1051 MiB, the largest measured, at
 * 0.14 GiB/s, the slowest rate measured, is about 7.4 seconds. **The number is therefore set by
 * the worst case and not by the ordinary one.** Two seconds plus that overrun is 9.4, which clears
 * the ten-second `console_run` timeout the MCP client applies — a sweep that answers honestly must
 * not be reported to the agent as a request that never came back.
 *
 * The margin over an ordinary sweep is about 1.55x, not the two-to-three an earlier revision of
 * this comment claimed from its three best runs: the broadest sample taken — 201 consecutive
 * sweeps through a boot and a world load — has a slowest of 1287 ms against this 2000. What
 * carries "nothing a caller asks for on purpose is cut short" is that sample itself, where not one
 * sweep was truncated under the worst heap conditions available, rather than any ratio.
 *
 * Slicing a region would bound the overrun properly and is the honest follow-up. An earlier
 * revision of this comment rejected it as costing "a second scan of the overlap", which was wrong
 * by orders of magnitude. Recomputed from the constant beside it rather than from anyone's
 * estimate: `kMaxSignatureBytes` is 124, so a slice overlaps its neighbour by at most 123 bytes,
 * and a gibibyte cut at 64 MiB is 16 slices with 15 seams — under 2 KiB rescanned in total. What
 * slicing really costs is a rule for dropping the duplicate an overlap produces, and a second
 * place that reads the clock.
 */
inline constexpr std::uint64_t kMaxHeapSweepMilliseconds = 2000;

/**
 * Regions one heap walk may ask Windows to describe.
 *
 * The walk spends one `VirtualQuery` per region whether or not it keeps it, and the whole of the
 * game's address space — free space, images and file mappings included — was 2150 of them when
 * measured. This leaves room for a map thirty times more fragmented than that one, and still
 * bounds the walk itself to a few tens of milliseconds on a sweep that keeps nothing at all.
 */
inline constexpr std::size_t kMaxHeapSweepQueries = 65536;

/**
 * Bytes one page holds.
 *
 * Not a number chosen here: it is the granularity `VirtualQuery` reports state and protection at
 * on x64, so it is the finest division of a region that Windows itself will ever describe, and the
 * finest one a fingerprint can be taken at without inventing a boundary. It is also the last hop
 * an investigation makes by hand — `mem.read` returns 256 bytes, so a page is sixteen of them.
 */
inline constexpr std::size_t kPageBytes = 4096;

/**
 * Regions one photograph may fingerprint.
 *
 * Measured rather than guessed, from the sweeps `mem.scan_heap` reported in orbit and at the
 * character-select screen: 1676, 1728, 1763 committed private regions across three launches, and
 * 2150 steps for the whole address space including free space and every mapping. This is twice the
 * largest of those counts, which is the same headroom rule `kMaxHeapSweepBytes` is set by, and at
 * 24 bytes an entry it is 96 KiB of static storage — the photograph has to be held between two
 * console calls, and this module allocates nothing.
 *
 * A photograph that fills it is not a photograph of the heap, and says so rather than letting the
 * regions past it come back as freed on the next comparison.
 */
inline constexpr std::size_t kWatchRegionCapacity = 4096;

/**
 * Pages one region's photograph may fingerprint.
 *
 * The largest single region this game was measured to hold is 1051 MiB, so covering one whole
 * arena is what this number has to buy. Half a million pages is 2 GiB — just under twice that
 * region — at four bytes a fingerprint, which is 2 MiB of static storage. Storing more per page
 * would multiply that by the width of whatever was added, which is why what is stored is a
 * fingerprint and not the bytes.
 */
inline constexpr std::size_t kWatchPageCapacity = 512 * 1024;

/**
 * One region reduced to a fingerprint: what a photograph holds, and all a comparison needs.
 *
 * Base and size are carried beside the hash because they are what decides whether two entries are
 * even about the same memory. A region that kept its base and changed its size is not the region
 * that was photographed, and comparing their hashes would be comparing two different spans.
 */
struct RegionFingerprint {
    std::uintptr_t base{};
    std::size_t size{};
    std::uint32_t hash{};
    /**
     * True when reading the region to fingerprint it faulted, which makes `hash` meaningless.
     *
     * A region that could not be read is one that cannot be compared. Marking it is what keeps the
     * comparison from inventing a value for it and reporting a change, or the absence of one,
     * about bytes nobody ever read.
     */
    bool unreadable{};
};

/**
 * What one comparison of two photographs found.
 *
 * Six counts rather than one, because they ask a caller for different things. `changed` is the
 * answer the command exists for. `added`, `removed` and `resized` are the map moving underneath
 * it, and a caller told only "something is different" would go looking for a difference in bytes
 * that were never there to differ. `unknown` is the honest hole: a region one of the two
 * photographs could not read.
 */
struct WatchDelta {
    /** Entries present in both, of the same size, whose fingerprints agree. */
    std::size_t unchanged{};
    /** Entries present in both, of the same size, whose fingerprints differ. */
    std::size_t changed{};
    /** Entries the second photograph has and the first does not. */
    std::size_t added{};
    /** Entries the first photograph has and the second does not. */
    std::size_t removed{};
    /** Entries sharing a base whose size changed, which are never compared. */
    std::size_t resized{};
    /** Entries one photograph or the other could not read, which are never compared either. */
    std::size_t unknown{};
};

/**
 * One mapped region, reduced to what a read gate needs to decide.
 *
 * `VirtualQuery` reports considerably more than this. Keeping the decision to three fields is
 * what lets the containment rule be a pure function, testable against a region that never
 * existed, including the case that actually happens: a range running off the end of one.
 */
struct Region {
    std::uintptr_t base{};
    std::size_t size{};
    /** True only when the region is committed and its protection permits a plain read. */
    bool readable{};
    /** True only when the region is committed and its protection permits a plain store. */
    bool writable{};
    /** True when the region's pages may be executed, whatever else they allow. */
    bool executable{};
    /**
     * True only when the region is committed private memory: neither an image mapping nor a view
     * of a file. It is the term that tells a heap from the image mapped beside it, and nothing
     * before `sweep_heap` had a reason to ask.
     */
    bool privatePages{};
};

/**
 * How one heap sweep ended.
 *
 * A sweep that stopped early and a sweep that finished answer different questions, so the two
 * never fold into one outcome.
 *
 * `completed` is a statement about **the walk**, not about coverage: it says every region the
 * address space held was described and offered. Whether each was actually searched is the
 * visitor's business and this layer never learns of it — `memory_console.cpp`'s visitor skips a
 * region whose scan faults, counts it, and clears its own coverage flag. A visitor author reading
 * `completed` as "nothing was missed" would be wrong, and would ship the overclaim this module has
 * been corrected for more than once.
 */
enum class SweepStatus : std::uint8_t {
    /** The walk reached the end of the address space and offered every region it found. */
    completed,
    /** A ceiling stopped it, whether the one on bytes searched or the one on regions queried. */
    capped,
    /**
     * The time budget stopped it. Kept apart from `capped` because it asks the caller for a
     * different correction: the signature's first exact byte is what costs the time.
     */
    timedOut,
    /** The visitor stopped it, having seen everything it came for. */
    halted,
    /**
     * The walk could not go on: Windows described a region it cannot step past, or it was handed
     * no visitor to give a region to. Both are conditions the walk cannot proceed under and
     * neither is a fact about the heap, so they share an outcome — but a reader should not be
     * told the first when it was the second.
     */
    inconsistent,
};

/** What one heap sweep covered, and why it stopped covering it. */
struct HeapSweep {
    SweepStatus status{SweepStatus::completed};
    /** Regions handed to the visitor. */
    std::size_t regions{};
    /** Bytes those regions hold, which is what a caller reads a miss against. */
    std::size_t bytes{};
};

/**
 * Receives one region a heap sweep kept.
 *
 * @param context Whatever the caller handed `sweep_heap`, untouched.
 * @param region A committed, private, readable region.
 * @return True to carry on walking, false to stop the walk here.
 */
using RegionVisitor = bool (*)(void* context, const Region& region) noexcept;

/**
 * One hexdump row, already split the way the console model stores it.
 *
 * A full line — 16 address digits, two spaces and 47 byte columns — is 65 characters and does not
 * fit one text value. The address becomes the row key and the bytes become the row text, so the
 * line survives whole across the two halves a `Row` already has.
 */
struct HexRow {
    std::array<char, kAddressTextCapacity + 1> address{};
    std::size_t addressLength{};
    std::array<char, kRowTextCapacity + 1> bytes{};
    std::size_t bytesLength{};
};

/** Base and size of the process's own image, which is what turns an address into an offset. */
struct MainImage {
    std::uintptr_t base{};
    std::size_t size{};
};

/** Characters a PE section name occupies, where it is padded with nulls rather than terminated. */
inline constexpr std::size_t kSectionNameCapacity = 8;

/**
 * Sections one image may carry.
 *
 * The PE/COFF format's own maximum, so no real image can present more and none has to be skipped.
 * The game's image uses eleven of them.
 */
inline constexpr std::size_t kSectionCapacity = 96;

/**
 * One mapped section of an image, reduced to what a sweep and its report need.
 *
 * The name is carried because a match's section is the first thing that tells an investigator
 * whether they found code, a string, a vtable or a live object — an address alone does not.
 */
struct ImageSection {
    std::array<char, kSectionNameCapacity + 1> name{};
    std::size_t nameLength{};
    std::uintptr_t base{};
    std::size_t size{};
    /** True when the section's characteristics mark it executable. */
    bool executable{};
    /**
     * True when the section's characteristics mark it writable.
     *
     * Carried for the same reason `executable` is, and it has to be: this image's pages are
     * `PAGE_EXECUTE_READWRITE` from end to end, so the protection calls `.rdata`, `.pdata` and
     * `.rsrc` writable when the image itself does not. Const vtables, the import address table and
     * unwind info all live in those, and a wrong byte in any of them is code corruption reached
     * without ever touching a section marked executable.
     */
    bool writable{};
};

/** Every readable section of one image, in the order the section table lists them. */
struct ImageSections {
    std::array<ImageSection, kSectionCapacity> items{};
    std::size_t count{};
};

/**
 * Why a signature text was refused.
 *
 * Each names one mistake a caller can make and fix, so the console's summary can say what to
 * change rather than that something was wrong.
 */
enum class SignatureStatus : std::uint8_t {
    ok,
    /** No characters at all. */
    empty,
    /** More characters than `kMaxSignatureBytes` bytes can hold. */
    tooLong,
    /** An odd character count, so the last byte is missing a digit. */
    oddLength,
    /** A character that is neither a hex digit nor a question mark. */
    badCharacter,
    /** One half of a byte written as a wildcard and the other as a digit. */
    halfWildcard,
    /** Every byte a wildcard, which would match at every address and answer nothing. */
    allWildcard,
};

/**
 * What one whole signature text produced.
 *
 * A signature may arrive as up to `kSignatureTokenCapacity` tokens, so a refusal has to say which
 * one was wrong: told only that something was malformed, a caller holding four tokens has to
 * bisect them by hand.
 */
struct SignatureParse {
    SignatureStatus status{SignatureStatus::ok};
    /** Bytes compiled, zero unless the status is `ok`. */
    std::size_t count{};
    /**
     * Index of the token the status is about. Zero when the status is `ok`, and zero for
     * `allWildcard`, which is a property of the whole signature rather than of one token.
     */
    std::size_t token{};
};

/**
 * Why a run of plain hex bytes was refused.
 *
 * Deliberately not `SignatureStatus`: a write has no wildcards, so its complaints must not offer
 * them. A question mark here is simply not a hex digit.
 */
enum class ByteTextStatus : std::uint8_t {
    ok,
    /** No characters at all. */
    empty,
    /** More bytes than the destination holds. */
    tooLong,
    /** An odd character count, so the last byte is missing a digit. */
    oddLength,
    /** A character that is not a hex digit. */
    badCharacter,
};

/** Why a read was refused. Each cause is distinct because each has a different fix. */
enum class ReadStatus : std::uint8_t {
    ok,
    /** A count of zero, which asks for nothing. */
    emptyRange,
    /** More than `kMaxReadBytes`, or more than the destination holds. */
    tooLarge,
    /** The range is not wholly inside one committed, readable region. */
    unreadable,
};

/** Why a write was refused. Each cause is distinct because each has a different fix. */
enum class WriteStatus : std::uint8_t {
    ok,
    /** No bytes to write, which changes nothing while looking like it asked to. */
    emptyRange,
    /** More than `kMaxWriteBytes`. */
    tooLarge,
    /**
     * The range is not writable: nothing is mapped there, or it runs off the end of the region or
     * section holding it, or the pages are read-only, or the image's own section table marks that
     * section read-only.
     */
    unwritable,
    /** The range is code, which this module refuses on purpose. */
    executable,
    /**
     * The range is inside the game's image but not wholly inside one section this command may
     * write: the PE headers, the padding between two sections, a range running off the end of a
     * writable section, or an image whose section table could not be read. A range running off a
     * section that is code, or that the image marks read-only, is reported as what that section
     * is instead, because shortening such a write would not help.
     */
    outsideDataSection,
    /** The range cleared the gate and Windows still refused the store, which is a lost race. */
    failed,
};

/**
 * Converts an address to a pointer without an integer-to-pointer cast.
 *
 * The bits are copied rather than cast because the addresses this module handles arrive as
 * integers from the console and leave as pointers to the scanner, and a cast in that direction is
 * the one the toolchain is entitled to treat as provenance-free.
 *
 * @param address Address to convert.
 * @return A pointer holding the same bits.
 */
[[nodiscard]] const std::byte* as_byte_pointer(std::uintptr_t address) noexcept;

/**
 * Converts a pointer to an address without a pointer-to-integer cast.
 * @param pointer Pointer to convert.
 * @return An address holding the same bits.
 */
[[nodiscard]] std::uintptr_t as_address(const void* pointer) noexcept;

/**
 * Tests whether a whole range lies inside one region.
 *
 * Written so no intermediate can wrap: a range that straddles the end of its region is the case
 * that occurs in practice, because structures sit near region boundaries, and an address plus a
 * count is exactly the expression that overflows when it does.
 *
 * @param region Region to test against.
 * @param address First byte of the range.
 * @param count Bytes in the range.
 * @return True when the region is readable and holds every byte of the range.
 */
[[nodiscard]] bool
region_contains(const Region& region, std::uintptr_t address, std::size_t count) noexcept;

/**
 * Asks Windows which region an address falls in.
 * @param address Address to describe.
 * @param output Filled only when `VirtualQuery` answered.
 * @return True when the region was described.
 */
[[nodiscard]] bool query_region(std::uintptr_t address, Region& output) noexcept;

/**
 * The one gate every read in this module passes through.
 * @param address First byte of the range.
 * @param count Bytes in the range.
 * @return True when the whole range is committed and readable.
 */
[[nodiscard]] bool readable(std::uintptr_t address, std::size_t count) noexcept;

/**
 * The one gate every write in this module passes through.
 * @param address First byte of the range.
 * @param count Bytes in the range.
 * @return True when the whole range is committed, writable and not executable.
 */
[[nodiscard]] bool writable(std::uintptr_t address, std::size_t count) noexcept;

/**
 * Copies a range out of this process, refusing rather than faulting.
 *
 * The copy itself goes through `ReadProcessMemory` even though the gate has already cleared the
 * range: the gate answers about the instant it ran, and another thread may unmap between then and
 * the copy. Windows reports that as a failed call instead of raising into this thread.
 *
 * @param address First byte to read.
 * @param count Bytes to read.
 * @param output Destination, which must hold `count` bytes.
 * @return `ok`, or the cause that stopped the read.
 */
[[nodiscard]] ReadStatus
read(std::uintptr_t address, std::size_t count, std::span<std::byte> output) noexcept;

/**
 * Stores a bounded range into this process, refusing rather than faulting — and logging either
 * way.
 *
 * Three things are refused here that `read` is happy to allow, and each is deliberate:
 *
 * 1. **A region that is not writable.** Making it writable first would be trivial and is exactly
 *    what must not happen: `VirtualProtect` on a page the game deliberately left read-only trades
 *    a clean refusal for a corruption whose cause is a screen away from its effect.
 * 2. **Code, even where its pages already allow a store.** A wrong byte in data usually yields a
 *    wrong value; a wrong byte in code yields an illegal instruction on a thread nobody here
 *    controls, at a moment nobody chose. This repository already has a reviewed path for changing
 *    code — the detour layer — which handles protection and atomicity properly, and a console
 *    command spraying bytes into `.text` would race it.
 *
 *    What counts as code is decided by the game's own section table inside its image, and by the
 *    page protection outside it. That split is measured rather than assumed: this game's image is
 *    mapped `PAGE_EXECUTE_READWRITE` from its first section to its last, so the protection says
 *    "executable" about every byte of `.data` and would refuse every write worth making. The
 *    section table is the only honest description of what is code in a packed image. Outside the
 *    image there is no section table, and an executable mapping out there is a JIT or trampoline
 *    page rather than a field, so the protection is both all there is and the right answer.
 *
 *    The same table is read for the same reason about **writability**, and not only about
 *    execution. A flattened protection calls `.rdata`, `.pdata` and `.rsrc` writable when the
 *    image does not, and those hold const vtables, the import address table and unwind info —
 *    indirect code, corrupted without a byte of any executable section being touched. Elevating
 *    the table as the honest account of what is code and then ignoring its account of what is
 *    writable would have left the writability refusal structurally dead exactly where this module
 *    tells callers to write.
 *
 *    A range inside the image that is in no section at all, or that straddles two, is refused as
 *    well: the PE headers and the alignment padding hold nothing a caller means to change.
 * 3. **A range wider than `kMaxWriteBytes`.** A write is a hypothesis about one field.
 *
 * Every call is logged, refused calls included, with its address and the bytes it carried. An
 * untraced store into a live process is undebuggable: by the time the symptom shows, the only
 * record of what caused it is the log line. Logging lives here rather than in the console so no
 * caller can reach a store without leaving one.
 *
 * @param address First byte to write.
 * @param bytes Bytes to store, between one and `kMaxWriteBytes` of them.
 * @return `ok`, or the cause that stopped the write. Nothing is stored unless it is `ok`.
 */
[[nodiscard]] WriteStatus write(std::uintptr_t address, std::span<const std::byte> bytes) noexcept;

/**
 * Compiles one runtime signature token into pattern bytes.
 *
 * The token is space-free — `488BD9C74138????` — two hex characters to a byte and `??` for a
 * wildcard. A caller with more bytes than one token carries splits them across several and uses
 * `parse_signature_tokens`; this remains the single-token contract, wildcard rule included.
 *
 * @param text Signature token, without spaces.
 * @param output Storage receiving the compiled bytes.
 * @param count Receives the byte count, zero unless the status is `ok`.
 * @return `ok`, or the reason the text was refused.
 */
[[nodiscard]] SignatureStatus parse_signature(std::string_view text,
                                              std::span<patterns::PatternByte> output,
                                              std::size_t& count) noexcept;

/**
 * Compiles a signature written as several tokens into one run of pattern bytes.
 *
 * The tokens are concatenated in order, so `488BD9 C74138` is the same signature as `488BD9C74138`
 * and a caller splits wherever it suits them. That is what makes the repository's own signatures
 * expressible: one console text value carries 31 bytes and `kTransportKind` is 56.
 *
 * Wildcards are judged over the whole signature rather than one token at a time — a token that is
 * nothing but wildcards is ordinary as long as some other token pins a byte down.
 *
 * @param tokens Signature parts, in order, none of them containing a space.
 * @param output Storage receiving the compiled bytes.
 * @return The outcome, including which token was refused when one was.
 */
[[nodiscard]] SignatureParse
parse_signature_tokens(std::span<const std::string_view> tokens,
                       std::span<patterns::PatternByte> output) noexcept;

/**
 * Compiles a run of plain hex bytes, which is what a write carries.
 *
 * No wildcards: a write has to know every byte it stores, and `??` would leave nothing to put
 * there. A question mark is therefore reported as the bad character it is.
 *
 * @param text Hex characters, two to a byte, without spaces.
 * @param output Storage receiving the bytes.
 * @param count Receives the byte count, zero unless the status is `ok`.
 * @return `ok`, or the reason the text was refused.
 */
[[nodiscard]] ByteTextStatus
parse_bytes(std::string_view text, std::span<std::byte> output, std::size_t& count) noexcept;

/**
 * Writes one address as 16 uppercase hex digits.
 *
 * Fixed width rather than trimmed, so rows line up under one another and a reader compares two
 * addresses by looking at them.
 *
 * @param address Address to write.
 * @param output Destination, which must hold `kAddressTextCapacity` characters.
 * @return Characters written, or zero when the destination is too small.
 */
[[nodiscard]] std::size_t format_address(std::uintptr_t address, std::span<char> output) noexcept;

/**
 * Formats one hexdump row: its address, and its bytes as uppercase hex pairs.
 *
 * A short run is written short rather than padded, so the last row of a read that does not divide
 * by 16 says how many bytes it actually carries.
 *
 * @param address Address of the row's first byte.
 * @param bytes Between one and `kBytesPerRow` bytes.
 * @param output Cleared, then filled only on success.
 * @return True when the row was formatted.
 */
[[nodiscard]] bool
format_row(std::uintptr_t address, std::span<const std::byte> bytes, HexRow& output) noexcept;

/**
 * Walks the whole address space and hands over every committed private readable region.
 *
 * This is the one thing in this module that describes memory without reading it, and the
 * distinction is load-bearing: nothing here dereferences a region, so whether a visitor may
 * safely read one is the visitor's own question. `memory_console.cpp` answers it, at length, for
 * the one visitor that exists.
 *
 * The walk starts at address zero and steps to `BaseAddress + RegionSize` each time, keeping what
 * is committed, private and readable under the same protection mask every gate here uses, and
 * stopping on whichever of its three ceilings it reaches first — bytes searched, regions queried,
 * or milliseconds spent, the last checked between regions and never inside one. Image
 * and file mappings are left out: `mem.scan` and `mem.scan_data` already sweep the image, and a
 * view of a file is not where a live object lives. A region Windows describes with no size, or
 * one whose end does not lie past where the walk already stands, stops the walk under
 * `inconsistent` — neither can be stepped over without inventing an address, and inventing one is
 * how a walk starts reading a region nobody described.
 *
 * @param visit Called once per kept region, in address order. A null visitor is `inconsistent`.
 * @param context Passed to `visit` untouched.
 * @return What the sweep covered, and why it stopped.
 */
[[nodiscard]] HeapSweep sweep_heap(RegionVisitor visit, void* context) noexcept;

/**
 * Folds a run of bytes into the four that stand for it in a photograph.
 *
 * **This dereferences whatever span it is handed and checks nothing**, exactly as `format_row`
 * does. It is arithmetic over memory the caller already holds, and whether that memory may be read
 * is the caller's question; `memory_console.cpp` answers it for the one caller that hands over a
 * region of the living heap, and guards the call.
 *
 * The fold is a multiply-xor over 64-bit words in the FNV-1a shape, with the tail folded in the
 * same way a byte at a time, and the 64-bit state halved onto itself at the end. Three things
 * picked it, and none of them is cryptographic strength:
 *
 * 1. **It has to be stable.** No seed, no address, no clock: the same bytes fingerprint the same
 *    way in this call and in the one three seconds later, or every comparison is noise.
 * 2. **It has to be fast enough to run over the whole heap twice.** A byte-at-a-time FNV-1a is
 *    about a gigabyte a second, and ~4 GiB is what this game holds — two photographs of that would
 *    spend most of ten seconds, which is the consumer's whole timeout. A word at a time is eight
 *    times fewer multiplies for the same bytes.
 * 3. **Its failure has to be the right shape.** A collision reports memory that moved as memory
 *    that did not. Multiplication by an odd constant is a bijection modulo 2^64 and xor with a
 *    constant preserves distinctness, so two different runs of the same length always leave the
 *    64-bit state different; the only way they agree is the final halving onto 32 bits. That is
 *    one chance in 2^32 **per entry compared against its own predecessor** — not a birthday
 *    problem, because entries are never compared against each other.
 *
 * @param bytes Run to fold. An empty run folds to a defined value and reads nothing.
 * @return The fingerprint, which every byte of the run feeds into, and which a run of a different
 *         length reaches by a different number of multiplies.
 */
[[nodiscard]] std::uint32_t fingerprint(std::span<const std::byte> bytes) noexcept;

/**
 * Counts the leading entries of a photograph that lie below an address.
 *
 * A photograph that filled its table covers the address space only as far as it got, and comparing
 * past that bound would report every region beyond it as freed. Trimming both photographs to the
 * lower of their two bounds is what keeps the counts about memory both of them actually saw.
 *
 * @param entries Fingerprints in ascending base order, as a walk produces them.
 * @param limit First address the photograph does not cover.
 * @return Entries whose base lies below `limit`, which is where to cut the span.
 */
[[nodiscard]] std::size_t fingerprints_below(std::span<const RegionFingerprint> entries,
                                             std::uintptr_t limit) noexcept;

/**
 * Compares two photographs and reports what moved between them.
 *
 * Both spans must be in ascending base order, which is what a walk of the address space produces
 * and what lets this pair entries up in one pass without a search. An entry appears in exactly one
 * count, and a region whose *base* changed is one `removed` and one `added` rather than a fourth
 * category: nothing in a fingerprint identifies an allocation across a move, and inventing that
 * identity would mean claiming two spans of bytes are the same object because they are the same
 * size.
 *
 * Pairing on base has a second consequence, in the opposite direction and less visible. A region
 * the game freed and re-allocated at the same base with the same size pairs with its predecessor
 * and is compared to it, so if the new object's bytes happen to agree it is reported `unchanged`.
 * A move yields two rows a caller can see; a reuse yields a **false negative** they cannot. There
 * is no fix inside this function — `VirtualQuery`'s `AllocationBase` does not distinguish it
 * either — so it is stated rather than guarded against.
 *
 * @param before The stored photograph.
 * @param after The photograph just taken.
 * @param changed Receives the bases of the changed regions, in address order, as many as fit. The
 *        delta's own `changed` is the true count, which may be larger.
 * @return What the comparison found.
 */
[[nodiscard]] WatchDelta compare_regions(std::span<const RegionFingerprint> before,
                                         std::span<const RegionFingerprint> after,
                                         std::span<std::uintptr_t> changed) noexcept;

/**
 * Reads the base and size of the process's own image.
 *
 * The headers are read through `read` like anything else, so a mapping that is not what a PE
 * image should look like is refused instead of trusted.
 *
 * @param output Filled only on success.
 * @return True when the image was described.
 */
[[nodiscard]] bool main_image(MainImage& output) noexcept;

/**
 * Reads the readable sections of the process's own image.
 *
 * The whole section table goes through `read` like everything else here, so a header that does not
 * describe a PE is refused rather than believed, and a section reaching past `SizeOfImage` refuses
 * the whole enumeration rather than being quietly dropped: a table that is wrong once cannot be
 * trusted for the entries either side of it.
 *
 * Sections without a read bit are left out, and each surviving section's first byte is queried so
 * a header describing a span the loader did not map that way is skipped. That query is a filter on
 * the first byte and **not** a coverage proof for the rest of the span — see `memory_console.cpp`
 * for why no such proof is attempted.
 *
 * @param output Cleared, then filled only on success.
 * @return True when the section table was read and every section it described was consistent.
 */
[[nodiscard]] bool main_image_sections(ImageSections& output) noexcept;

} // namespace sunrise::client::memory::probe
