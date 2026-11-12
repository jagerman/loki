#include <gtest/gtest.h>

#include "common/uint128_format.h"
#include "oxen_economy.h"

namespace {

using oxen::fold_base_emission;
using oxen::uint128;

constexpr uint64_t F = oxen::FOLD_EMISSION_FLAT_BLOCKS;
constexpr uint64_t T = oxen::FOLD_EMISSION_TAPER_BLOCKS;
constexpr uint64_t R = oxen::FOLD_EMISSION_TAPER_EXTRA;
constexpr uint64_t V = oxen::FOLD_EMISSION_FLAT_REWARD;
constexpr uint64_t s = oxen::FOLD_EMISSION_TAPER_STEP;
constexpr uint64_t c = oxen::FOLD_EMISSION_TAPER_OFFSET;

static_assert(fold_base_emission(0) == V);
static_assert(fold_base_emission(F + T) == 0);

TEST(fold_emission, total_is_exact) {
    uint128 total;
    for (uint64_t i = 0; i < F + T + 10; i++)
        total += fold_base_emission(i);
    EXPECT_EQ(total, oxen::FOLD_EMISSION_TOTAL) << fmt::format("{}", total);
    EXPECT_EQ(fmt::format("{}", total), "6000000000000000000000000");
}

TEST(fold_emission, schedule) {
    EXPECT_EQ(fold_base_emission(0), V);
    EXPECT_EQ(fold_base_emission(F - 1), V);
    // The taper's first block drops by the offset (less the extra unit)
    EXPECT_EQ(fold_base_emission(F), V - c + 1);
    EXPECT_EQ(fold_base_emission(F + R - 1), V - s * (R - 1) - c + 1);
    EXPECT_EQ(fold_base_emission(F + R), V - s * R - c);
    EXPECT_EQ(fold_base_emission(F + T - 1), V - s * (T - 1) - c);
    EXPECT_EQ(fold_base_emission(F + T - 1), uint128{21'674'499'005'018u});
    EXPECT_EQ(fold_base_emission(F + T), uint128{});
    EXPECT_EQ(fold_base_emission(F + T + 1'000'000), uint128{});

    // Strictly decreasing through the taper, by the step (and one more where the extra unit stops)
    for (uint64_t j = 1; j < T; j++) {
        auto prev = fold_base_emission(F + j - 1), cur = fold_base_emission(F + j);
        ASSERT_EQ(prev - cur, uint128{j == R ? s + 1 : s}) << "taper block " << j;
    }
}

}  // namespace
