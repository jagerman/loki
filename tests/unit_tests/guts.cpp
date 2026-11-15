// So that std::span checks that it's constructed with its own size (only this file's spans; the
// assertions don't change libstdc++'s ABI).
#define _GLIBCXX_ASSERTIONS 1

#include "common/guts.h"
#include "crypto/hash.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdlib>

TEST(guts, span_guts_wider_elements) {
    // The default ("fast") style forks this process, which other tests leave with threads running
    // (deadlocking the child); this one runs the death tests in a fresh process instead.
    GTEST_FLAG_SET(death_test_style, "threadsafe");
    EXPECT_EXIT(
            {
                uint64_t x = 0;
                auto s = tools::span_guts<uint16_t>(x);
                std::exit(s.size() == 4 && static_cast<void*>(s.data()) == &x ? 0 : 1);
            },
            ::testing::ExitedWithCode(0),
            "");
    EXPECT_EXIT(
            {
                const uint64_t x = 0;
                auto s = tools::span_guts<uint16_t>(x);
                std::exit(s.size() == 4 && static_cast<const void*>(s.data()) == &x ? 0 : 1);
            },
            ::testing::ExitedWithCode(0),
            "");
}

// A view, span or pointer is a handle to some data, whose own bytes the guts functions would take in
// place of the data's, so they don't accept one.
static_assert(!tools::safe_to_memcpy<std::string_view>);
static_assert(!tools::safe_to_memcpy<std::basic_string_view<unsigned char>>);
static_assert(!tools::safe_to_memcpy<std::span<const std::byte>>);
static_assert(!tools::safe_to_memcpy<std::span<const char, 16>>);
static_assert(!tools::safe_to_memcpy<const char*>);
static_assert(!tools::safe_to_memcpy<uint64_t*>);
static_assert(tools::safe_to_memcpy<uint64_t>);
static_assert(tools::safe_to_memcpy<crypto::hash>);
