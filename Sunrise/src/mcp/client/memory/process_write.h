#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace sunrise::client::memory {

/**
 * Copies one range into this process using the Windows memory API.
 *
 * The Windows call is used rather than a plain `std::memcpy` for the same reason the read uses it:
 * a caller's range has been checked against what `VirtualQuery` said a moment earlier, and another
 * thread may change that in between. Windows reports the loss as a failed call, where a raw store
 * would raise inside whichever of the game's threads happens to be here.
 *
 * @param address Runtime destination address.
 * @param input Bytes to store there.
 * @return True when Windows copies every supplied byte.
 */
[[nodiscard]] bool write_current_process(std::uintptr_t address,
                                         std::span<const std::byte> input) noexcept;

} // namespace sunrise::client::memory
