#include <cstdlib>

#include <optional>
#include <string>

#include <catch2/catch_test_macros.hpp>

#include <shng/config.hpp>

#include "support/time_scale.hpp"

namespace {
    /// Sets SHNG_TEST_TIME_SCALE for its lifetime and restores what it found.
    class scale_env {
      public:
        explicit scale_env(const char *value) {
            m_old = shng::test::env_value("SHNG_TEST_TIME_SCALE");
            set(value);
        }

        ~scale_env() { set(m_old ? m_old->c_str() : nullptr); }

        scale_env(const scale_env &)            = delete;
        scale_env &operator=(const scale_env &) = delete;

      private:
        static void set(const char *value) {
#ifdef SHNG_OS_WINDOWS
            _putenv_s("SHNG_TEST_TIME_SCALE", value != nullptr ? value : "");
#else
            if (value != nullptr) {
                setenv("SHNG_TEST_TIME_SCALE", value, 1);
            } else {
                unsetenv("SHNG_TEST_TIME_SCALE");
            }
#endif
        }

        std::optional<std::string> m_old;
    };
} // namespace

TEST_CASE("time_scale is 1 unless the variable is a positive integer", "[time_scale]") {
    {
        scale_env env(nullptr);
        CHECK(shng::test::time_scale() == 1);
    }
    for (const char *bad : {"", "0", "-3", "abc", "4x", " ", "1.5", "99999999999999999999"}) {
        INFO("value: \"" << bad << "\"");
        scale_env env(bad);
        CHECK(shng::test::time_scale() == 1);
    }
    {
        scale_env env("4");
        CHECK(shng::test::time_scale() == 4);
    }
    {
        scale_env env("1");
        CHECK(shng::test::time_scale() == 1);
    }
}
