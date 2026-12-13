#pragma once

#include <cerrno>
#include <climits>
#include <cstdlib>

#include <optional>
#include <string>

#include <shng/config.hpp>

#ifdef SHNG_OS_WINDOWS
#    include <windows.h>
#endif

namespace shng::test {
    /// The value of environment variable `name`, or nothing if it is unset.
    inline auto env_value(const char *name) -> std::optional<std::string> {
#ifdef SHNG_OS_WINDOWS
        const DWORD size = GetEnvironmentVariableA(name, nullptr, 0);
        if (size == 0) {
            return std::nullopt;
        }
        std::string value(size, '\0');
        const DWORD length = GetEnvironmentVariableA(name, value.data(), size);
        if (length >= size) {
            return std::nullopt;
        }
        value.resize(length);
        return value;
#else
        // NOLINTNEXTLINE(concurrency-mt-unsafe)
        const char *value = std::getenv(name);
        if (value == nullptr) {
            return std::nullopt;
        }
        return std::string(value);
#endif
    }

    /// The factor timing bounds are multiplied by: SHNG_TEST_TIME_SCALE when it is a positive
    /// integer, 1 otherwise. A slow guest raises it; the bounds themselves stay what they are on
    /// real hardware.
    inline auto time_scale() -> int {
        const auto text = env_value("SHNG_TEST_TIME_SCALE");
        if (!text) {
            return 1;
        }
        char *end             = nullptr;
        errno                 = 0;
        const long long value = std::strtoll(text->c_str(), &end, 10);
        if (end == text->c_str() || *end != '\0' || errno != 0 || value < 1 || value > INT_MAX) {
            return 1;
        }
        return static_cast<int>(value);
    }
} // namespace shng::test
