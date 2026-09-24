#include <cstddef>
#include <cstdint>
#include <string_view>

#include "mcp_settings.h"

namespace sunrise::mcp::settings {
namespace {

/** Nesting deeper than this is refused rather than recursed into. */
constexpr std::size_t kMaxDepth = 16;

/**
 * A reader for the JSON subset `mcp.json` needs: every value is walked, but only the few keys this
 * layer knows are kept. Upstream's reader would do, but its primitives are private to
 * `core/settings/parser.h`, so this one is ours.
 */
class Reader final {
public:
    explicit Reader(std::string_view text) noexcept : text_(text) {}

    /** Reads the top-level object into `output`. @return False on any defect. */
    [[nodiscard]] bool document(Settings& output) noexcept {
        skip_space();
        if (!object([this, &output](std::string_view key) noexcept {
                return key == "endpoint" ? endpoint(output.endpoint) : skip_value(1);
            })) {
            return false;
        }
        skip_space();
        return at_ == text_.size();
    }

private:
    [[nodiscard]] bool endpoint(EndpointSettings& output) noexcept {
        return object([this, &output](std::string_view key) noexcept {
            if (key == "enabled") {
                return boolean(output.enabled);
            }
            if (key == "port") {
                std::int64_t port = 0;
                if (!integer(port) || port < 1 || port > 65535) {
                    return false;
                }
                output.port = static_cast<std::uint16_t>(port);
                return true;
            }
            return skip_value(2);
        });
    }

    /** Walks one object, handing each key to `member`, which must consume the value. */
    template <typename Member>
    [[nodiscard]] bool object(Member member) noexcept {
        if (!take('{')) {
            return false;
        }
        skip_space();
        if (take('}')) {
            return true;
        }
        for (;;) {
            std::string_view key;
            skip_space();
            if (!string(key)) {
                return false;
            }
            skip_space();
            if (!take(':')) {
                return false;
            }
            skip_space();
            if (!member(key)) {
                return false;
            }
            skip_space();
            if (take('}')) {
                return true;
            }
            if (!take(',')) {
                return false;
            }
        }
    }

    [[nodiscard]] bool skip_value(std::size_t depth) noexcept {
        if (depth > kMaxDepth || at_ >= text_.size()) {
            return false;
        }
        const char next = text_[at_];
        if (next == '{') {
            return object([this, depth](std::string_view) noexcept { return skip_value(depth + 1); });
        }
        if (next == '[') {
            ++at_;
            skip_space();
            if (take(']')) {
                return true;
            }
            for (;;) {
                skip_space();
                if (!skip_value(depth + 1)) {
                    return false;
                }
                skip_space();
                if (take(']')) {
                    return true;
                }
                if (!take(',')) {
                    return false;
                }
            }
        }
        if (next == '"') {
            std::string_view ignored;
            return string(ignored);
        }
        if (next == 't' || next == 'f') {
            bool ignored = false;
            return boolean(ignored);
        }
        if (literal("null")) {
            return true;
        }
        return number();
    }

    /** Reads a string without decoding escapes; keys this layer compares never contain one. */
    [[nodiscard]] bool string(std::string_view& output) noexcept {
        if (!take('"')) {
            return false;
        }
        const std::size_t start = at_;
        while (at_ < text_.size()) {
            const char next = text_[at_];
            if (next == '"') {
                output = text_.substr(start, at_ - start);
                ++at_;
                return true;
            }
            if (static_cast<unsigned char>(next) < 0x20) {
                return false;
            }
            at_ += next == '\\' ? 2 : 1;
        }
        return false;
    }

    [[nodiscard]] bool boolean(bool& output) noexcept {
        if (literal("true")) {
            output = true;
            return true;
        }
        if (literal("false")) {
            output = false;
            return true;
        }
        return false;
    }

    /** Reads an integer; a fraction or exponent makes it a number this layer does not accept. */
    [[nodiscard]] bool integer(std::int64_t& output) noexcept {
        const bool negative = take('-');
        const std::size_t start = at_;
        std::int64_t value = 0;
        while (at_ < text_.size() && text_[at_] >= '0' && text_[at_] <= '9') {
            if (value > 1'000'000) {
                return false;
            }
            value = value * 10 + (text_[at_] - '0');
            ++at_;
        }
        if (at_ == start
            || (at_ < text_.size() && (text_[at_] == '.' || text_[at_] == 'e' || text_[at_] == 'E'))) {
            return false;
        }
        output = negative ? -value : value;
        return true;
    }

    /** Skips any JSON number. */
    [[nodiscard]] bool number() noexcept {
        static_cast<void>(take('-'));
        const std::size_t start = at_;
        while (at_ < text_.size()) {
            const char next = text_[at_];
            if ((next >= '0' && next <= '9') || next == '.' || next == 'e' || next == 'E'
                || next == '+' || next == '-') {
                ++at_;
                continue;
            }
            break;
        }
        return at_ != start;
    }

    [[nodiscard]] bool literal(std::string_view word) noexcept {
        if (text_.substr(at_, word.size()) != word) {
            return false;
        }
        at_ += word.size();
        return true;
    }

    [[nodiscard]] bool take(char expected) noexcept {
        if (at_ < text_.size() && text_[at_] == expected) {
            ++at_;
            return true;
        }
        return false;
    }

    void skip_space() noexcept {
        while (at_ < text_.size()
               && (text_[at_] == ' ' || text_[at_] == '\t' || text_[at_] == '\r' || text_[at_] == '\n')) {
            ++at_;
        }
    }

    std::string_view text_;
    std::size_t at_{};
};

} // namespace

bool parse(std::string_view document, Settings& output) noexcept {
    constexpr std::string_view kByteOrderMark = "\xEF\xBB\xBF";
    if (document.starts_with(kByteOrderMark)) {
        document.remove_prefix(kByteOrderMark.size());
    }
    // Parsed into a copy so a document that fails half-way changes nothing.
    Settings parsed{};
    if (!Reader(document).document(parsed)) {
        return false;
    }
    output = parsed;
    return true;
}

} // namespace sunrise::mcp::settings
