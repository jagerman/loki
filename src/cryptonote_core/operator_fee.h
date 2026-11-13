#pragma once

#include <compare>
#include <cstdint>
#include <variant>

#include "common/uint128.h"
#include "cryptonote_config.h"

namespace service_nodes {

// A node operator's fee as a fraction of old::STAKING_PORTIONS, as nodes registered before HF23
// have it.
struct fee_portions {
    uint64_t portions = 0;

    auto operator<=>(const fee_portions&) const = default;
};

// A node operator's fee in basis points (out of cryptonote::STAKING_FEE_BASIS), as every node has
// it from HF23.
struct fee_basis_points {
    uint64_t bp = 0;

    auto operator<=>(const fee_basis_points&) const = default;
};

using operator_fee = std::variant<fee_portions, fee_basis_points>;

// The fee in basis points nearest to `fee` (so that a fee registered in basis points and stored as
// portions, floor(bp * STAKING_PORTIONS / STAKING_FEE_BASIS), converts back to exactly its bp).
constexpr fee_basis_points to_basis_points(fee_portions fee) {
    constexpr uint64_t P = cryptonote::old::STAKING_PORTIONS;
    return {.bp = ((oxen::uint128{fee.portions} * cryptonote::STAKING_FEE_BASIS + P / 2) / P)
                          .to_u64()};
}

// The portions that a fee in basis points was stored as before HF23: floor(bp * STAKING_PORTIONS /
// STAKING_FEE_BASIS).  (With the identity overload, a fee of either kind as portions.)
constexpr fee_portions to_portions(fee_basis_points fee) {
    return {.portions = (oxen::uint128{fee.bp} * cryptonote::old::STAKING_PORTIONS /
                         cryptonote::STAKING_FEE_BASIS)
                                .to_u64()};
}
constexpr fee_portions to_portions(fee_portions fee) {
    return fee;
}

// A fraction of old::STAKING_PORTIONS in millionths, rounded to the nearest.
constexpr uint32_t portions_to_millionths(uint64_t portions) {
    constexpr uint64_t half_millionth = 9223372036855ULL;  // half of 1/1'000'000 of the whole
    return portions < half_millionth ? 0 : (portions - half_millionth) / (2 * half_millionth) + 1;
}

// A fee in millionths: for basis points exactly bp * 100; for portions, to the nearest.
constexpr uint32_t fee_millionths(fee_basis_points fee) {
    return static_cast<uint32_t>(fee.bp * 100);
}
constexpr uint32_t fee_millionths(fee_portions fee) {
    return portions_to_millionths(fee.portions);
}

}  // namespace service_nodes
