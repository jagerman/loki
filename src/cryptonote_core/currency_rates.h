#pragma once

#include <span>
#include <utility>

#include "common/uint128.h"
#include "cryptonote_config.h"

namespace cryptonote {

// The lowest and highest rate a currency can have in a block whose previous rate for it is `prev`:
// at most prev/L2_REWARD_MAX_DECREASE_DIVISOR below and prev/L2_REWARD_MAX_INCREASE_DIVISOR above,
// but no higher than the largest uint128 (so that the range always holds `prev`, however high a
// vote set it).  So a rate of 0 stays at 0, and one below either divisor can't move that way.
constexpr std::pair<oxen::uint128, oxen::uint128> rate_step_range(const oxen::uint128& prev) {
    constexpr oxen::uint128 max{~uint64_t{0}, ~uint64_t{0}};
    const auto up = prev / L2_REWARD_MAX_INCREASE_DIVISOR;
    return {prev - prev / L2_REWARD_MAX_DECREASE_DIVISOR, up > max - prev ? max : prev + up};
}

// Checks a block's l2_rates against `prev`, every currency's previous rate by currency index: one
// rate for each currency, each within rate_step_range of its previous rate.  Throws
// std::runtime_error naming the first that isn't.
void check_rates(std::span<const oxen::uint128> prev, std::span<const oxen::uint128> rates);

}  // namespace cryptonote
