#pragma once

#include <cstdint>

#include "uint128.h"

namespace oxen {

namespace detail {

    // 2^(-r/den) as a fraction of 2^64, for 0 <= r < den: the series e^-y = 1 - y + y²/2! - y³/3!
    // + ... for y = (r/den)·ln 2 < 0.7 in 64-bit fixed point, each term truncated, so that the
    // result is within about 20 parts in 2^64 of the exact value.
    constexpr uint128 exp2_neg_frac(uint64_t r, uint64_t den) {
        constexpr uint64_t LN2 = 0xB172'17F7'D1CF'79AC;  // ln 2 · 2^64, rounded
        const uint64_t y = (uint128{LN2} * r / den).to_u64();
        uint128 sum{1, 0};
        uint64_t term = y;
        for (uint64_t k = 1; term != 0;) {
            if (k % 2)
                sum -= term;
            else
                sum += term;
            ++k;
            term = (uint128{term}.mul_frac(y) / k).to_u64();
        }
        return sum;
    }

}  // namespace detail

// amount / 2^(n/den), rounded down, for amount < 2^63: amount times detail::exp2_neg_frac(n % den,
// den), shifted down by 64 + n / den.  This computation (not the exact quotient, from which it can
// differ by one where that is within about amount·2^-60 of an integer) is what consensus values
// defined with it are.
constexpr uint64_t div_exp2(uint64_t amount, uint64_t n, uint64_t den) {
    return ((detail::exp2_neg_frac(n % den, den) * amount) >> (64 + n / den)).to_u64();
}

}  // namespace oxen
