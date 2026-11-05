#pragma once

// C++-only additions to int-util.h's 128-bit helpers.

#include <bit>
#include <cassert>
#include <cstdint>

#include "int-util.h"

// Computes floor(a * b / d) for a fixed divisor d, with exactly the same result as
// mul128_div64(a, b, d), but without a 128-bit division per call: d's reciprocal is computed once,
// at construction, and each division is then a few multiplications (Möller & Granlund, "Improved
// division by invariant integers", IEEE Trans. Computers 60(2), 2011, algorithm 4).  As with
// mul128_div64, the quotient must fit in 64 bits.
class mul128_div64_by {
  public:
    constexpr explicit mul128_div64_by(uint64_t d) :
#ifdef __SIZEOF_INT128__
            shift{std::countl_zero(d)},
            d_norm{d << shift},
            // floor((2^128 - 1) / d_norm) - 2^64: the quotient is in [2^64, 2^65), so its low 64
            // bits are the reciprocal.
            v{static_cast<uint64_t>(~static_cast<unsigned __int128>(0) / d_norm)}
#else
            divisor{d}
#endif
    {
    }

    constexpr uint64_t operator()(uint64_t a, uint64_t b) const {
#ifdef __SIZEOF_INT128__
        const auto n = static_cast<unsigned __int128>(a) * b;
        uint64_t u1 = static_cast<uint64_t>(n >> 64), u0 = static_cast<uint64_t>(n);
        if (shift) {
            u1 = (u1 << shift) | (u0 >> (64 - shift));
            u0 <<= shift;
        }
        assert(u1 < d_norm);  // i.e. the quotient fits in 64 bits

        const auto q = static_cast<unsigned __int128>(v) * u1 +
                       ((static_cast<unsigned __int128>(u1) << 64) | u0);
        uint64_t q1 = static_cast<uint64_t>(q >> 64) + 1;
        const auto q0 = static_cast<uint64_t>(q);
        uint64_t r = u0 - q1 * d_norm;
        if (r > q0) {
            q1--;
            r += d_norm;
        }
        if (r >= d_norm)  // Rare
            q1++;
        return q1;
#else
        return mul128_div64(a, b, divisor);
#endif
    }

  private:
#ifdef __SIZEOF_INT128__
    int shift;
    uint64_t d_norm;
    uint64_t v;
#else
    uint64_t divisor;
#endif
};
