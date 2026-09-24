#pragma once

#include <cstdint>
#include <string_view>

/**
 * The MCP layer's own settings, read from `mcp.json` beside Sunrise's `settings.json`.
 *
 * They live in a file of their own because upstream deletes `settings.json` and writes its bundled
 * default whenever the file's `version` is older than the build's (`settings_runtime.cpp`), so a key
 * of ours kept there would vanish on every upstream version bump.
 */
namespace sunrise::mcp::settings {

/** The loopback port the console endpoint binds when it is enabled. */
inline constexpr std::uint16_t kDefaultEndpointPort = 30975;

/**
 * Console endpoint policy.
 *
 * Off by default: installing the layer must not open a port nobody asked for.
 */
struct EndpointSettings {
    /** Off answers nothing; on binds the loopback listener at `port`. */
    bool enabled{false};
    /** Loopback port bound while enabled. Unused while off. */
    std::uint16_t port{kDefaultEndpointPort};
};

/** Everything `mcp.json` can set. */
struct Settings {
    EndpointSettings endpoint{};
};

/** How the last `load` ended. Every outcome but `loaded` leaves the defaults in place. */
enum class LoadResult : std::uint8_t {
    notLoaded,
    loaded,
    absent,
    unreadable,
    invalid,
};

/**
 * Parses one whole `mcp.json` document.
 *
 * A leading UTF-8 byte order mark is accepted, keys this layer does not know are skipped, and the
 * top level must be an object.
 *
 * @param document The file's bytes.
 * @param output Receives the settings, only when the whole document is valid; left alone otherwise.
 * @return False on malformed JSON, a known key holding the wrong type, or a port outside 1-65535.
 */
[[nodiscard]] bool parse(std::string_view document, Settings& output) noexcept;

/**
 * Reads `<artifact directory>\mcp.json` and keeps what it finds, logging one line that says how the
 * read ended. A missing file is not an error: the defaults stand and the endpoint stays off.
 * @param module This DLL's module handle, which locates the artifact directory.
 * @return How the read ended.
 */
[[nodiscard]] LoadResult load(void* module) noexcept;

/** @return The settings the last `load` settled on, or the defaults before any load. */
[[nodiscard]] Settings current() noexcept;

} // namespace sunrise::mcp::settings
