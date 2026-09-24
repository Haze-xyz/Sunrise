#include <Windows.h>

#include <array>
#include <cstdint>
#include <mutex>
#include <string_view>

#include "../../core/filesystem/path.h"
#include "../../core/logging/log.h"
#include "../../core/threading/srw_lock.h"
#include "mcp_settings.h"

namespace sunrise::mcp::settings {
namespace {

/** Sits beside `settings.json`, in the folder upstream owns for its own files. */
constexpr std::wstring_view kFileSuffix = L"\\mcp.json";
/** A settings file this small never needs more; anything larger is not one of ours. */
constexpr std::size_t kCapacity = 64 * 1024;

core::threading::SrwLock g_lock{};
Settings g_settings{};

[[nodiscard]] std::string_view result_name(LoadResult result) noexcept {
    switch (result) {
    case LoadResult::loaded:
        return "loaded";
    case LoadResult::absent:
        return "absent";
    case LoadResult::unreadable:
        return "unreadable";
    case LoadResult::invalid:
        return "invalid";
    case LoadResult::notLoaded:
        break;
    }
    return "not_loaded";
}

/** Reads the whole file into `buffer`. @return The outcome, with `read` set on `loaded`. */
[[nodiscard]] LoadResult read_file(void* module, std::array<char, kCapacity>& buffer, DWORD& read) noexcept {
    core::path::Buffer filePath;
    if (!core::path::artifact_directory(module, filePath) || !core::path::append(filePath, kFileSuffix)) {
        return LoadResult::unreadable;
    }
    const HANDLE file = CreateFileW(filePath.chars.data(),
                                    GENERIC_READ,
                                    FILE_SHARE_READ,
                                    nullptr,
                                    OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL,
                                    nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? LoadResult::absent
                                                                              : LoadResult::unreadable;
    }
    LARGE_INTEGER size{};
    const bool sized = GetFileSizeEx(file, &size) != FALSE && size.QuadPart >= 0
                       && static_cast<std::uint64_t>(size.QuadPart) <= buffer.size();
    const bool readOk =
        sized
        && ReadFile(file, buffer.data(), static_cast<DWORD>(size.QuadPart), &read, nullptr) != FALSE
        && read == size.QuadPart;
    CloseHandle(file);
    return readOk ? LoadResult::loaded : LoadResult::unreadable;
}

} // namespace

LoadResult load(void* module) noexcept {
    // Static rather than on the stack: 64 KiB is more than a hooked thread's stack should be asked
    // for, and load runs once, from initialization, on one thread.
    static std::array<char, kCapacity> buffer{};
    DWORD read = 0;
    LoadResult result = read_file(module, buffer, read);
    Settings parsed{};
    if (result == LoadResult::loaded && !parse(std::string_view(buffer.data(), read), parsed)) {
        result = LoadResult::invalid;
        parsed = Settings{};
    }
    {
        const std::scoped_lock guard{g_lock};
        g_settings = parsed;
    }
    const std::string_view name = result_name(result);
    core::log::writef(core::log::Channel::core,
                      result == LoadResult::loaded || result == LoadResult::absent ? core::log::Level::info
                                                                                  : core::log::Level::warn,
                      "ev=mcp stage=settings result=%.*s endpoint=%s port=%u",
                      static_cast<int>(name.size()),
                      name.data(),
                      parsed.endpoint.enabled ? "on" : "off",
                      static_cast<unsigned>(parsed.endpoint.port));
    return result;
}

Settings current() noexcept {
    const std::scoped_lock guard{g_lock};
    return g_settings;
}

} // namespace sunrise::mcp::settings
