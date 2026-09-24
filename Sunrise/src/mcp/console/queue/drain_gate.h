#pragma once

#include <atomic>

namespace sunrise::mcp {

/**
 * Lets one thread at a time run the console drain, and turns every other thread away rather than
 * making it wait.
 *
 * The drain used to run under the renderer's exclusive lock, which made it single-threaded for
 * free. It now runs from `present()` after that lock is released, so nothing else guarantees it,
 * and the console handlers keep static state (`mem.watch`'s photograph, the scrollback) that
 * assumes one drainer. A thread turned away loses nothing: the lines stay queued for the next
 * frame.
 */
class DrainGate final {
public:
    /**
     * Runs `work` unless another thread is already inside.
     * @return True when `work` ran on this call.
     */
    template <typename Work> bool run_exclusive(Work&& work) noexcept {
        if (busy_.test_and_set(std::memory_order_acquire)) {
            return false;
        }
        work();
        busy_.clear(std::memory_order_release);
        return true;
    }

private:
    std::atomic_flag busy_ = ATOMIC_FLAG_INIT;
};

} // namespace sunrise::mcp
