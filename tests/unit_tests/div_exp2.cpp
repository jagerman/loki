#include "common/div_exp2.h"

#include <gtest/gtest.h>

#include "cryptonote_basic/double_rounding.h"

namespace {

// At whole powers of two the division is a shift, exactly.
TEST(div_exp2, whole_powers) {
    for (uint64_t amount :
         {uint64_t{0}, uint64_t{1}, uint64_t{35'000'000'000'000}, (uint64_t{1} << 63) - 1})
        for (uint64_t k = 0; k < 70; k++)
            EXPECT_EQ(oxen::div_exp2(amount, k * 129'600, 129'600), k < 64 ? amount >> k : 0)
                    << amount << " / 2^" << k;
}

// The quotient never increases as the exponent does.
TEST(div_exp2, decreasing) {
    uint64_t prev = oxen::div_exp2(100'000'000'000, 0, 64'800);
    for (uint64_t n = 1; n < 2'000'000; n += 7) {
        const uint64_t q = oxen::div_exp2(100'000'000'000, n, 64'800);
        ASSERT_LE(q, prev) << n;
        prev = q;
    }
}

// The lists of heights where the original double arithmetic rounded differently are closed.
TEST(double_rounding, sizes) {
    using namespace cryptonote::double_rounding;
    EXPECT_EQ(STAKING_REQUIREMENT_ROUNDED_UP.size(), 430);
    EXPECT_EQ(STAKING_REQUIREMENT_ROUNDED_DOWN.size(), 69);
    EXPECT_EQ(BLOCK_REWARD_V8_ROUNDED_UP.size(), 1);
    EXPECT_EQ(LWMA_DIFFICULTY_ROUNDED_UP.size(), 1);
}

}  // namespace
