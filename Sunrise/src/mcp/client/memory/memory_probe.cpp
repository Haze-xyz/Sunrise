#include "memory_probe.h"

#include <Windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string_view>

#include "../../../core/logging/log.h"
#include "../../../client/memory/current_process_memory.h"
#include "process_write.h"

namespace sunrise::client::memory::probe {
namespace {

/** Hex digits, uppercase because a dump is read against a disassembler that prints uppercase. */
inline constexpr std::string_view kHexDigits = "0123456789ABCDEF";
/** FNV-1a's 64-bit offset basis, borrowed for its shape rather than for its guarantees. */
inline constexpr std::uint64_t kFingerprintBasis = 14695981039346656037ULL;
/** FNV-1a's 64-bit prime. Odd, which is the property the fold's distinctness argument rests on. */
inline constexpr std::uint64_t kFingerprintPrime = 1099511628211ULL;
/** Bits in half of the fingerprint's state, which is how far the top half is folded down. */
inline constexpr unsigned kFingerprintFoldShift = 32;
/** Bits one hex digit carries. */
inline constexpr unsigned kBitsPerDigit = 4;
/** Low nibble of a byte. */
inline constexpr unsigned kLowNibble = 0xF;
/** Characters one signature byte costs: two hex digits, or two question marks. */
inline constexpr std::size_t kCharactersPerByte = 2;
/** A wildcard byte is written as two of these, so no byte is ever half a wildcard. */
inline constexpr char kWildcardCharacter = '?';
/** Returned by `hex_value` for anything that is not a hex digit. */
inline constexpr unsigned kNotHexDigit = 16;
/** Hex digits above 9 start here. */
inline constexpr unsigned kFirstLetterValue = 10;

/**
 * Protections under which a plain read is defined.
 *
 * Execute-only and no-access are absent because a read of either faults. `PAGE_GUARD` is handled
 * separately rather than by omission: it is a modifier bit that rides on top of one of these, and
 * touching a guarded page raises before it returns a byte.
 */
inline constexpr DWORD kReadableProtection = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY
                                             | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE
                                             | PAGE_EXECUTE_WRITECOPY;

/**
 * Protections under which a plain store is defined.
 *
 * The two execute-and-write forms are listed so `executable` can be reported separately from
 * `writable`: a caller pointing at an `EXECUTE_READWRITE` page — which this process has, because
 * Detours makes them — deserves to be told it is aiming at code, not that the page is read-only.
 */
inline constexpr DWORD kWritableProtection =
    PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/** Protections that permit execution, whatever else they permit. */
inline constexpr DWORD kExecutableProtection =
    PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/**
 * Reads one hex digit.
 *
 * The compile-time parser in patterns/signature_text.h has the same table, and is deliberately not
 * borrowed from: it is `consteval` all the way down and exists to fail a build, while this reads a
 * string a caller typed a moment ago and has to answer at run time.
 *
 * @param digit ASCII character.
 * @return Its value, or `kNotHexDigit` when it is not a hex digit.
 */
[[nodiscard]] unsigned hex_value(char digit) noexcept {
    if (digit >= '0' && digit <= '9') {
        return static_cast<unsigned>(digit - '0');
    }
    if (digit >= 'a' && digit <= 'f') {
        return static_cast<unsigned>(digit - 'a') + kFirstLetterValue;
    }
    if (digit >= 'A' && digit <= 'F') {
        return static_cast<unsigned>(digit - 'A') + kFirstLetterValue;
    }
    return kNotHexDigit;
}

/** @param protection A region's protection flags. @return True when a plain read is defined. */
[[nodiscard]] bool readable_protection(DWORD protection) noexcept {
    return (protection & PAGE_GUARD) == 0 && (protection & PAGE_NOACCESS) == 0
           && (protection & kReadableProtection) != 0;
}

/** @param protection A region's protection flags. @return True when a plain store is defined. */
[[nodiscard]] bool writable_protection(DWORD protection) noexcept {
    return (protection & PAGE_GUARD) == 0 && (protection & PAGE_NOACCESS) == 0
           && (protection & kWritableProtection) != 0;
}

/** @param protection A region's protection flags. @return True when its pages may be executed. */
[[nodiscard]] bool executable_protection(DWORD protection) noexcept {
    return (protection & kExecutableProtection) != 0;
}

/**
 * Tests whether a whole range lies inside a region's bounds, saying nothing about protection.
 *
 * Split out so the read gate and the write gate share one arithmetic and differ only in the
 * permission each demands. The arithmetic is the part that has to be right: `address + count` is
 * the expression that wraps, and a range running off the end of its region is exactly the input
 * that makes it wrap.
 *
 * @param region Region to test against.
 * @param address First byte of the range.
 * @param count Bytes in the range.
 * @return True when every byte of the range falls inside the region.
 */
[[nodiscard]] bool
region_holds(const Region& region, std::uintptr_t address, std::size_t count) noexcept {
    if (count == 0 || address < region.base) {
        return false;
    }
    const std::uintptr_t offset = address - region.base;
    if (offset >= region.size) {
        return false;
    }
    return count <= region.size - offset;
}

/**
 * The one gate-and-copy every read in this file goes through, header reads included.
 *
 * Kept apart from the public `read` so the console's per-call size limit lives with the console
 * concern it belongs to, while the safety check has exactly one implementation and no caller that
 * can reach memory around it.
 *
 * @param address First byte to read.
 * @param destination Destination, whose size is the range checked and copied.
 * @return True when the range cleared the gate and Windows copied all of it.
 */
[[nodiscard]] bool copy_checked(std::uintptr_t address, std::span<std::byte> destination) noexcept {
    return readable(address, destination.size())
           && read_current_process(nullptr, address, destination);
}

/**
 * Reads and validates one mapped image's DOS and NT headers, through the gate.
 *
 * Shared by the two public readers so there is one idea of what "this is a PE" means, and so
 * neither can drift into trusting a mapping the other would have refused.
 *
 * @param base Image base.
 * @param dos Receives the DOS header.
 * @param headers Receives the NT headers.
 * @return True when both headers read and describe a 64-bit PE image of non-zero size.
 */
[[nodiscard]] bool read_image_headers(std::uintptr_t base,
                                      IMAGE_DOS_HEADER& dos,
                                      IMAGE_NT_HEADERS64& headers) noexcept {
    if (base == 0) {
        return false;
    }
    if (!copy_checked(base, std::as_writable_bytes(std::span(&dos, 1)))
        || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return false;
    }
    const std::uintptr_t headerAddress = base + static_cast<std::uintptr_t>(dos.e_lfanew);
    return copy_checked(headerAddress, std::as_writable_bytes(std::span(&headers, 1)))
           && headers.Signature == IMAGE_NT_SIGNATURE
           && headers.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC
           && headers.OptionalHeader.SizeOfImage != 0;
}

/** @param status Outcome to name. @return The word a log line carries as its result. */
[[nodiscard]] std::string_view write_result_name(WriteStatus status) noexcept {
    switch (status) {
    case WriteStatus::ok:
        return "ok";
    case WriteStatus::emptyRange:
        return "empty";
    case WriteStatus::tooLarge:
        return "too_large";
    case WriteStatus::unwritable:
        return "unwritable";
    case WriteStatus::executable:
        return "executable";
    case WriteStatus::outsideDataSection:
        return "outside_data_section";
    case WriteStatus::failed:
        return "failed";
    }
    return "unknown";
}

/**
 * Records one write attempt, whatever became of it.
 *
 * A refusal is logged as well as a store, because the sequence of what was attempted is what makes
 * a later symptom explicable, and a caller who mistyped an address twice should be able to see it.
 *
 * @param address Address the caller aimed at.
 * @param bytes Bytes the caller supplied.
 * @param status What the write gate decided.
 */
void log_write(std::uintptr_t address,
               std::span<const std::byte> bytes,
               WriteStatus status) noexcept {
    std::array<char, core::log::kLineCapacity> line{};
    const std::string_view result = write_result_name(status);
    const int written = std::snprintf(line.data(),
                                      line.size(),
                                      "ev=mem.write address=0x%016llX count=%zu result=%.*s "
                                      "bytes=",
                                      static_cast<unsigned long long>(address),
                                      bytes.size(),
                                      static_cast<int>(result.size()),
                                      result.data());
    if (written <= 0) {
        return;
    }
    const auto produced = static_cast<std::size_t>(written);
    std::size_t length = produced < line.size() ? produced : line.size() - 1;
    static_cast<void>(core::log::append_hex(line, length, bytes));
    core::log::write(core::log::Channel::client,
                     status == WriteStatus::ok ? core::log::Level::info : core::log::Level::warn,
                     std::string_view{line.data(), length});
}

/**
 * Decides what a range is, on whichever evidence describes it honestly.
 *
 * Inside the game's image that is the section table and nothing else. The image is mapped
 * `PAGE_EXECUTE_READWRITE` from its first section to its last — measured on the running game, not
 * assumed — so its page protection calls every byte of `.data` executable and would refuse every
 * write worth making. Outside the image there is no section table to consult, and an executable
 * mapping out there is a JIT or trampoline page rather than a field, so the protection is both all
 * there is and the right answer.
 *
 * A range inside the image that lies in no section, or that runs off the end of the one it starts
 * in, is refused whole: the PE headers and the alignment padding hold nothing a caller means to
 * change, and a straddling write is refused for the same reason a straddling read is.
 *
 * @param address First byte of the range.
 * @param count Bytes in the range.
 * @param region Region the address falls in, already queried by the caller.
 * @return `ok` when the range may be written, or the refusal that describes it.
 */
[[nodiscard]] WriteStatus
classify_write_target(std::uintptr_t address, std::size_t count, const Region& region) noexcept {
    MainImage image{};
    if (!main_image(image) || address < image.base || address - image.base >= image.size) {
        return region.executable ? WriteStatus::executable : WriteStatus::ok;
    }

    ImageSections sections{};
    if (!main_image_sections(sections)) {
        // Inside the image with no table to read it by, nothing can be told from anything else.
        return WriteStatus::outsideDataSection;
    }
    for (std::size_t index = 0; index < sections.count; ++index) {
        const ImageSection& section = sections.items[index];
        if (address < section.base || address - section.base >= section.size) {
            continue;
        }
        // What the section *is* is decided before whether the range fits inside it. A caller
        // straddling the end of .text needs to be told they are aiming at code, and one
        // straddling the end of .rdata that the image marks it read-only; neither is helped by
        // being told to shorten a write that would be refused at any length. Only a section this
        // command may actually write reports the straddle as a straddle.
        if (section.executable) {
            return WriteStatus::executable;
        }
        // The table is consulted about writability for the same reason it is consulted about
        // execution, and refusing here is the only thing that stops a store into .rdata, .pdata
        // or .rsrc: the region check below cannot, because the flattened protection calls every
        // page of this image writable.
        if (!section.writable) {
            return WriteStatus::unwritable;
        }
        if (count > section.size - (address - section.base)) {
            return WriteStatus::outsideDataSection;
        }
        return WriteStatus::ok;
    }
    return WriteStatus::outsideDataSection;
}

/**
 * The gate-and-store the public `write` wraps, kept apart so no path can reach the store without
 * the log line the wrapper adds.
 *
 * @param address First byte to write.
 * @param bytes Bytes to store.
 * @return `ok`, or the cause that stopped the write.
 */
[[nodiscard]] WriteStatus store_checked(std::uintptr_t address,
                                        std::span<const std::byte> bytes) noexcept {
    if (bytes.empty()) {
        return WriteStatus::emptyRange;
    }
    if (bytes.size() > kMaxWriteBytes) {
        return WriteStatus::tooLarge;
    }
    Region region{};
    if (!query_region(address, region) || !region_holds(region, address, bytes.size())) {
        return WriteStatus::unwritable;
    }
    // What the range *is* is decided before whether its pages happen to allow a store, so a range
    // that is code is reported as code rather than lumped in with a read-only page. The two
    // refusals ask for different corrections, and in this game every byte of the image would
    // otherwise answer the wrong one.
    const WriteStatus kind = classify_write_target(address, bytes.size(), region);
    if (kind != WriteStatus::ok) {
        return kind;
    }
    if (!region.writable) {
        return WriteStatus::unwritable;
    }
    return write_current_process(address, bytes) ? WriteStatus::ok : WriteStatus::failed;
}

/**
 * Compiles one signature token, leaving the whole-signature judgements to the caller.
 *
 * Whether a signature is nothing but wildcards cannot be decided one token at a time, so this
 * reports what it saw and says nothing about it.
 *
 * @param text Token, without spaces.
 * @param output Storage receiving this token's bytes, sized to what is still free.
 * @param count Receives the byte count, zero unless the status is `ok`.
 * @param sawExact Set when the token pinned at least one byte down.
 * @return `ok`, or the reason the token was refused. Never `allWildcard`.
 */
[[nodiscard]] SignatureStatus parse_signature_token(std::string_view text,
                                                    std::span<patterns::PatternByte> output,
                                                    std::size_t& count,
                                                    bool& sawExact) noexcept {
    count = 0;
    if (text.empty()) {
        return SignatureStatus::empty;
    }
    if (text.size() % kCharactersPerByte != 0) {
        return SignatureStatus::oddLength;
    }
    const std::size_t byteCount = text.size() / kCharactersPerByte;
    if (byteCount > kMaxSignatureTokenBytes || byteCount > output.size()) {
        return SignatureStatus::tooLong;
    }

    for (std::size_t index = 0; index < byteCount; ++index) {
        const char high = text[index * kCharactersPerByte];
        const char low = text[(index * kCharactersPerByte) + 1];
        const bool highWildcard = high == kWildcardCharacter;
        const bool lowWildcard = low == kWildcardCharacter;
        if (highWildcard != lowWildcard) {
            return SignatureStatus::halfWildcard;
        }
        if (highWildcard) {
            // A default-constructed pattern byte is the inexact one the scanner skips.
            output[index] = patterns::PatternByte{};
            continue;
        }
        const unsigned highValue = hex_value(high);
        const unsigned lowValue = hex_value(low);
        if (highValue == kNotHexDigit || lowValue == kNotHexDigit) {
            return SignatureStatus::badCharacter;
        }
        output[index] = patterns::PatternByte{
            static_cast<std::byte>((highValue << kBitsPerDigit) | lowValue), true};
        sawExact = true;
    }
    count = byteCount;
    return SignatureStatus::ok;
}

} // namespace

/** Converts an address to a pointer without an integer-to-pointer cast. */
const std::byte* as_byte_pointer(std::uintptr_t address) noexcept {
    const std::byte* pointer = nullptr;
    static_assert(sizeof pointer == sizeof address);
    std::memcpy(&pointer, &address, sizeof pointer);
    return pointer;
}

/** Converts a pointer to an address without a pointer-to-integer cast. */
std::uintptr_t as_address(const void* pointer) noexcept {
    std::uintptr_t address = 0;
    static_assert(sizeof address == sizeof pointer);
    std::memcpy(&address, &pointer, sizeof address);
    return address;
}

/** Tests whether a whole range lies inside one region. */
bool region_contains(const Region& region, std::uintptr_t address, std::size_t count) noexcept {
    return region.readable && region_holds(region, address, count);
}

/** Asks Windows which region an address falls in. */
bool query_region(std::uintptr_t address, Region& output) noexcept {
    output = Region{};
    MEMORY_BASIC_INFORMATION information{};
    if (VirtualQuery(as_byte_pointer(address), &information, sizeof information)
        != sizeof information) {
        return false;
    }
    const bool committed = information.State == MEM_COMMIT;
    output.base = as_address(information.BaseAddress);
    output.size = information.RegionSize;
    output.readable = committed && readable_protection(information.Protect);
    output.writable = committed && writable_protection(information.Protect);
    // Reported for a committed region only: a reserved range's protection says nothing about what
    // its pages would allow, and a refusal that named it executable would be inventing a reason.
    output.executable = committed && executable_protection(information.Protect);
    // Committed for the same reason: `Type` is set on a reserved range too, and a heap sweep that
    // kept one would be searching pages that hold nothing yet.
    output.privatePages = committed && information.Type == MEM_PRIVATE;
    return true;
}

/** Walks the whole address space and hands over every committed private readable region. */
HeapSweep sweep_heap(RegionVisitor visit, void* context) noexcept {
    HeapSweep sweep{};
    if (visit == nullptr) {
        return HeapSweep{SweepStatus::inconsistent, 0, 0};
    }
    const std::uint64_t startedTick = GetTickCount64();
    std::uintptr_t address = 0;
    for (std::size_t queries = 0; queries < kMaxHeapSweepQueries; ++queries) {
        Region region{};
        if (!query_region(address, region)) {
            // `VirtualQuery` refuses an address past the last one this process could ever map,
            // and that refusal is the only end of the address space there is to find.
            return sweep;
        }
        const std::uintptr_t next = region.base + region.size;
        // A region of no size cannot be stepped over, and one whose end does not lie past where
        // the walk stands would send it back over ground it has already covered. Both are
        // reported rather than skipped: the alternative is a walk that never ends.
        if (region.size == 0 || next <= address) {
            sweep.status = SweepStatus::inconsistent;
            return sweep;
        }
        if (region.readable && region.privatePages) {
            // Written as a subtraction so no sum can wrap, and checked before the region is
            // handed over rather than after: the ceiling is a bound on what gets searched, and a
            // region reported as searched that was not would be worse than stopping short.
            if (region.size > kMaxHeapSweepBytes - sweep.bytes) {
                sweep.status = SweepStatus::capped;
                return sweep;
            }
            ++sweep.regions;
            sweep.bytes += region.size;
            if (!visit(context, region)) {
                sweep.status = SweepStatus::halted;
                return sweep;
            }
            // Asked after the region was searched rather than before, so a sweep always searches
            // something, and asked only where a region was searched, because the walk between
            // regions is not what costs the time. What one region costs is unbounded from here —
            // the header says by how much, measured.
            if (GetTickCount64() - startedTick >= kMaxHeapSweepMilliseconds) {
                sweep.status = SweepStatus::timedOut;
                return sweep;
            }
        }
        address = next;
    }
    sweep.status = SweepStatus::capped;
    return sweep;
}

/** Folds a run of bytes into the four that stand for it in a photograph. */
std::uint32_t fingerprint(std::span<const std::byte> bytes) noexcept {
    std::uint64_t state = kFingerprintBasis;
    std::size_t index = 0;
    // A word at a time, copied rather than reinterpreted: a region's base is page-aligned but a
    // caller's span need not be, and a load through a pointer this code cast would be reading an
    // object that is not there. The copy compiles to the same move.
    for (; index + sizeof(std::uint64_t) <= bytes.size(); index += sizeof(std::uint64_t)) {
        std::uint64_t word = 0;
        std::memcpy(&word, bytes.data() + index, sizeof word);
        state = (state ^ word) * kFingerprintPrime;
    }
    for (; index < bytes.size(); ++index) {
        state = (state ^ std::to_integer<std::uint64_t>(bytes[index])) * kFingerprintPrime;
    }
    // No separate fold of the length. An earlier revision folded the byte count in as well, on
    // the theory that a heap full of zeros needed it, and no check could tell the two versions
    // apart — which is the evidence that retired it. The *reason* it bought nothing took two
    // wrong turns before this one, so it is written out rather than asserted.
    //
    // Folding the length in would have been one more step of the same update, `s -> (s ^ n) * p`
    // with the run's length for `n`. That step is a bijection on the 64-bit state: xor with a
    // constant is one, and multiplication by an odd constant is one modulo a power of two. So for
    // any two runs **of the same length** it permutes every state to a new state and maps a
    // collision to a collision — it cannot merge two that differed or separate two that agreed.
    // Across runs of different lengths it swaps one arbitrary pairing for another. Either way it
    // cannot lower the collision rate, which is the only thing it was ever added to lower.
    //
    // Halved onto itself so a difference confined to the top of the state still reaches the
    // reported four bytes. Under multiplication a difference only ever moves toward the top, so
    // without this a change in the last byte read would be dropped on the floor.
    return static_cast<std::uint32_t>(state ^ (state >> kFingerprintFoldShift));
}

/** Counts the leading entries of a photograph that lie below an address. */
std::size_t fingerprints_below(std::span<const RegionFingerprint> entries,
                               std::uintptr_t limit) noexcept {
    std::size_t count = 0;
    while (count < entries.size() && entries[count].base < limit) {
        ++count;
    }
    return count;
}

/** Compares two photographs and reports what moved between them. */
WatchDelta compare_regions(std::span<const RegionFingerprint> before,
                           std::span<const RegionFingerprint> after,
                           std::span<std::uintptr_t> changed) noexcept {
    WatchDelta delta{};
    std::size_t written = 0;
    std::size_t first = 0;
    std::size_t second = 0;
    while (first < before.size() && second < after.size()) {
        if (before[first].base < after[second].base) {
            ++delta.removed;
            ++first;
            continue;
        }
        if (after[second].base < before[first].base) {
            ++delta.added;
            ++second;
            continue;
        }
        // Same base. What the two entries are about is decided before their fingerprints are
        // looked at, in the order a caller can act on: a region of another size is another span of
        // bytes, and one that was never read has no fingerprint to disagree with.
        if (before[first].size != after[second].size) {
            ++delta.resized;
        } else if (before[first].unreadable || after[second].unreadable) {
            ++delta.unknown;
        } else if (before[first].hash != after[second].hash) {
            if (written < changed.size()) {
                changed[written] = after[second].base;
                ++written;
            }
            ++delta.changed;
        } else {
            ++delta.unchanged;
        }
        ++first;
        ++second;
    }
    // Whatever either photograph still holds when the other has run out has no counterpart.
    delta.removed += before.size() - first;
    delta.added += after.size() - second;
    return delta;
}

/** The one gate every read in this module passes through. */
bool readable(std::uintptr_t address, std::size_t count) noexcept {
    Region region{};
    return query_region(address, region) && region_contains(region, address, count);
}

/** The one gate every write in this module passes through. */
bool writable(std::uintptr_t address, std::size_t count) noexcept {
    Region region{};
    if (count == 0 || !query_region(address, region) || !region_holds(region, address, count)) {
        return false;
    }
    // The same gate questions `write` asks, in the same order. It is deliberately *not* the whole
    // of what `write` applies: the store also caps a single call at `kMaxWriteBytes`, which is a
    // console-facing limit rather than a property of the range, and belongs with the call rather
    // than with the gate. So this answers "may this range be written", not "would that one call
    // succeed", and a range past the ceiling is answered yes here and `tooLarge` there.
    return classify_write_target(address, count, region) == WriteStatus::ok && region.writable;
}

/** Copies a range out of this process, refusing rather than faulting. */
ReadStatus read(std::uintptr_t address, std::size_t count, std::span<std::byte> output) noexcept {
    if (count == 0) {
        return ReadStatus::emptyRange;
    }
    if (count > kMaxReadBytes || count > output.size()) {
        return ReadStatus::tooLarge;
    }
    return copy_checked(address, output.first(count)) ? ReadStatus::ok : ReadStatus::unreadable;
}

/** Copies a bounded range into this process, refusing rather than faulting, and logging either
 * way. */
WriteStatus write(std::uintptr_t address, std::span<const std::byte> bytes) noexcept {
    const WriteStatus status = store_checked(address, bytes);
    log_write(address, bytes, status);
    return status;
}

/** Compiles one runtime signature token into pattern bytes. */
SignatureStatus parse_signature(std::string_view text,
                                std::span<patterns::PatternByte> output,
                                std::size_t& count) noexcept {
    bool anyExact = false;
    const SignatureStatus status = parse_signature_token(text, output, count, anyExact);
    if (status != SignatureStatus::ok) {
        return status;
    }
    // A signature of nothing but wildcards matches at every address in the image, so it answers
    // nothing while looking like it asked something. Refusing it names the mistake instead.
    if (!anyExact) {
        count = 0;
        return SignatureStatus::allWildcard;
    }
    return SignatureStatus::ok;
}

/** Compiles a signature written as several tokens into one run of pattern bytes. */
SignatureParse parse_signature_tokens(std::span<const std::string_view> tokens,
                                      std::span<patterns::PatternByte> output) noexcept {
    SignatureParse parsed{};
    if (tokens.empty()) {
        parsed.status = SignatureStatus::empty;
        return parsed;
    }

    bool anyExact = false;
    std::size_t total = 0;
    for (std::size_t index = 0; index < tokens.size(); ++index) {
        std::size_t produced = 0;
        const SignatureStatus status =
            parse_signature_token(tokens[index], output.subspan(total), produced, anyExact);
        if (status != SignatureStatus::ok) {
            parsed.status = status;
            parsed.token = index;
            return parsed;
        }
        total += produced;
    }
    if (!anyExact) {
        parsed.status = SignatureStatus::allWildcard;
        return parsed;
    }
    parsed.count = total;
    return parsed;
}

/** Compiles a run of plain hex bytes, which is what a write carries. */
ByteTextStatus
parse_bytes(std::string_view text, std::span<std::byte> output, std::size_t& count) noexcept {
    count = 0;
    if (text.empty()) {
        return ByteTextStatus::empty;
    }
    if (text.size() % kCharactersPerByte != 0) {
        return ByteTextStatus::oddLength;
    }
    const std::size_t byteCount = text.size() / kCharactersPerByte;
    if (byteCount > kMaxWriteBytes || byteCount > output.size()) {
        return ByteTextStatus::tooLong;
    }

    for (std::size_t index = 0; index < byteCount; ++index) {
        const unsigned highValue = hex_value(text[index * kCharactersPerByte]);
        const unsigned lowValue = hex_value(text[(index * kCharactersPerByte) + 1]);
        if (highValue == kNotHexDigit || lowValue == kNotHexDigit) {
            return ByteTextStatus::badCharacter;
        }
        output[index] = static_cast<std::byte>((highValue << kBitsPerDigit) | lowValue);
    }
    count = byteCount;
    return ByteTextStatus::ok;
}

/** Writes one address as 16 uppercase hex digits. */
std::size_t format_address(std::uintptr_t address, std::span<char> output) noexcept {
    if (output.size() < kAddressTextCapacity) {
        return 0;
    }
    for (std::size_t index = 0; index < kAddressTextCapacity; ++index) {
        const unsigned shift =
            static_cast<unsigned>(kAddressTextCapacity - 1 - index) * kBitsPerDigit;
        output[index] = kHexDigits[static_cast<std::size_t>((address >> shift) & kLowNibble)];
    }
    return kAddressTextCapacity;
}

/** Formats one hexdump row: its address, and its bytes as uppercase hex pairs. */
bool format_row(std::uintptr_t address, std::span<const std::byte> bytes, HexRow& output) noexcept {
    output = HexRow{};
    if (bytes.empty() || bytes.size() > kBytesPerRow) {
        return false;
    }
    output.addressLength = format_address(address, output.address);
    if (output.addressLength == 0) {
        return false;
    }
    std::size_t length = 0;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        if (index != 0) {
            output.bytes[length] = ' ';
            ++length;
        }
        const auto value = std::to_integer<unsigned>(bytes[index]);
        output.bytes[length] = kHexDigits[static_cast<std::size_t>(value >> kBitsPerDigit)];
        ++length;
        output.bytes[length] = kHexDigits[static_cast<std::size_t>(value & kLowNibble)];
        ++length;
    }
    output.bytesLength = length;
    return true;
}

/** Reads the base and size of the process's own image. */
bool main_image(MainImage& output) noexcept {
    output = MainImage{};
    const std::uintptr_t base = as_address(GetModuleHandleW(nullptr));
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 headers{};
    if (!read_image_headers(base, dos, headers)) {
        return false;
    }
    output.base = base;
    output.size = headers.OptionalHeader.SizeOfImage;
    return true;
}

/** Reads the readable sections of the process's own image. */
bool main_image_sections(ImageSections& output) noexcept {
    output = ImageSections{};
    const std::uintptr_t base = as_address(GetModuleHandleW(nullptr));
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS64 headers{};
    if (!read_image_headers(base, dos, headers)) {
        return false;
    }
    const std::size_t declared = headers.FileHeader.NumberOfSections;
    if (declared == 0 || declared > kSectionCapacity) {
        return false;
    }

    const std::size_t imageSize = headers.OptionalHeader.SizeOfImage;
    const std::uintptr_t table = base + static_cast<std::uintptr_t>(dos.e_lfanew) + sizeof(DWORD)
                                 + sizeof(IMAGE_FILE_HEADER)
                                 + headers.FileHeader.SizeOfOptionalHeader;

    for (std::size_t index = 0; index < declared; ++index) {
        IMAGE_SECTION_HEADER section{};
        const std::uintptr_t entryAddress = table + (index * sizeof(IMAGE_SECTION_HEADER));
        if (!copy_checked(entryAddress, std::as_writable_bytes(std::span(&section, 1)))) {
            return false;
        }
        const std::size_t virtualAddress = section.VirtualAddress;
        const std::size_t virtualSize = section.Misc.VirtualSize;
        // A section reaching past the image refuses the whole enumeration rather than being
        // dropped on its own: a table that is wrong here cannot be trusted for its neighbours,
        // and a sweep built from the survivors would be a sweep of an image nobody described.
        if (virtualAddress > imageSize || virtualSize > imageSize - virtualAddress) {
            return false;
        }
        if ((section.Characteristics & IMAGE_SCN_MEM_READ) == 0 || virtualSize == 0) {
            continue;
        }
        // A cheap sanity filter on the section's first byte, not a coverage proof for its span:
        // it catches a header describing a span the loader did not map that way, and it claims
        // nothing at all about the bytes after the first. See memory_console.cpp for why no
        // stronger claim is made here.
        Region region{};
        if (!query_region(base + virtualAddress, region) || !region.readable) {
            continue;
        }

        ImageSection& entry = output.items[output.count];
        entry.nameLength = 0;
        while (entry.nameLength < kSectionNameCapacity
               && section.Name[entry.nameLength] != static_cast<BYTE>(0)) {
            entry.name[entry.nameLength] = static_cast<char>(section.Name[entry.nameLength]);
            ++entry.nameLength;
        }
        entry.base = base + virtualAddress;
        entry.size = virtualSize;
        entry.executable = (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        entry.writable = (section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        ++output.count;
    }
    return output.count != 0;
}

} // namespace sunrise::client::memory::probe
