#pragma once

#include <array>
#include <bit>
#include <cassert>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <span>

#include "uint128_detail.h"

namespace oxen::detail {

/// Unsigned 128-bit integer stored as two 64-bit halves: `oxen::uint128` for compilers without
/// a native 128-bit integer type (see common/uint128.h for the semantics, which both
/// implementations share).  common/uint128.h only includes this header in that case; the tests
/// include it directly to check it against the native implementation.
class uint128_portable {
    // Declared high half first so that the defaulted comparisons order numerically.
    uint64_t hi_ = 0;
    uint64_t lo_ = 0;

    // The full 128-bit product of two 64-bit values, from 32-bit partial products.
    static constexpr uint128_portable mul_64_64(uint64_t a, uint64_t b) {
        const uint64_t a_lo = a & 0xffff'ffff, a_hi = a >> 32;
        const uint64_t b_lo = b & 0xffff'ffff, b_hi = b >> 32;
        const uint64_t ll = a_lo * b_lo, lh = a_lo * b_hi, hl = a_hi * b_lo, hh = a_hi * b_hi;
        // At most 3·(2^32 - 1), so this can't overflow:
        const uint64_t mid = (ll >> 32) + (lh & 0xffff'ffff) + (hl & 0xffff'ffff);
        return uint128_portable{
                hh + (lh >> 32) + (hl >> 32) + (mid >> 32), (mid << 32) | (ll & 0xffff'ffff)};
    }

    // Divides the 128-bit value (u1, u0) by v, where u1 < v (so that the quotient fits in 64
    // bits), returning the quotient and setting `rem` to the remainder.  This is Knuth's
    // algorithm D with 32-bit digits, as given (as divlu) in Hacker's Delight, 2nd ed., §9-4.
    static constexpr uint64_t div_128_64(uint64_t u1, uint64_t u0, uint64_t v, uint64_t& rem) {
        constexpr uint64_t b = uint64_t{1} << 32;
        assert(u1 < v);

        // Normalize so that v's top bit is set, which keeps each trial quotient digit below
        // within 2 of the true digit.
        const int s = std::countl_zero(v);
        v <<= s;
        const uint64_t vn1 = v >> 32, vn0 = v & 0xffff'ffff;
        const uint64_t un32 = (u1 << s) | (s == 0 ? 0 : u0 >> (64 - s));
        const uint64_t un10 = u0 << s;
        const uint64_t un1 = un10 >> 32, un0 = un10 & 0xffff'ffff;

        uint64_t q1 = un32 / vn1;
        uint64_t rhat = un32 - q1 * vn1;
        while (q1 >= b || q1 * vn0 > b * rhat + un1) {
            q1--;
            rhat += vn1;
            if (rhat >= b)
                break;
        }

        // Wraps mod 2^64 in the intermediate steps, but the true value fits in 64 bits.
        const uint64_t un21 = un32 * b + un1 - q1 * v;

        uint64_t q0 = un21 / vn1;
        rhat = un21 - q0 * vn1;
        while (q0 >= b || q0 * vn0 > b * rhat + un0) {
            q0--;
            rhat += vn1;
            if (rhat >= b)
                break;
        }

        rem = (un21 * b + un0 - q0 * v) >> s;
        return q1 * b + q0;
    }

    static constexpr uint128_portable divmod(const uint128_portable& x, uint64_t d, uint64_t& rem) {
        assert(d != 0);
        const uint64_t q_hi = x.hi_ / d;
        const uint64_t q_lo = div_128_64(x.hi_ % d, x.lo_, d, rem);
        return uint128_portable{q_hi, q_lo};
    }

  public:
    /// Constructs a zero value.
    constexpr uint128_portable() = default;

    /// Implicitly constructs from an unsigned integer of up to 64 bits.
    template <unsigned_up_to_64 T>
    constexpr uint128_portable(T v) : lo_{v} {}

    /// Implicitly constructs from a non-negative signed constant (such as a literal).
    template <signed_up_to_64 T>
    consteval uint128_portable(T v) : uint128_portable{u64_operand{v}.value()} {}

    /// Constructs the value `hi`·2^64 + `lo`.
    constexpr explicit uint128_portable(u64_operand hi, u64_operand lo) :
            hi_{hi.value()}, lo_{lo.value()} {}

    /// The high and low 64 bits of the value.
    constexpr uint64_t hi() const { return hi_; }
    constexpr uint64_t lo() const { return lo_; }

    /// Returns the value as a uint64_t; the value must fit (that is, `hi()` must be 0).
    constexpr uint64_t to_u64() const {
        assert(hi_ == 0);
        return lo_;
    }

    friend constexpr bool operator==(const uint128_portable&, const uint128_portable&) = default;
    friend constexpr std::strong_ordering operator<=>(
            const uint128_portable&, const uint128_portable&) = default;

    /// Addition and subtraction, wrapping modulo 2^128.
    // Takes its operand by value: with `x` aliasing *this (as in `a += a`), the carry below
    // would otherwise compare the updated low half with itself.
    constexpr uint128_portable& operator+=(uint128_portable x) {
        lo_ += x.lo_;
        hi_ += x.hi_ + (lo_ < x.lo_);
        return *this;
    }
    constexpr uint128_portable& operator-=(uint128_portable x) {
        const bool borrow = lo_ < x.lo_;
        lo_ -= x.lo_;
        hi_ -= x.hi_ + borrow;
        return *this;
    }
    friend constexpr uint128_portable operator+(uint128_portable a, const uint128_portable& b) {
        return a += b;
    }
    friend constexpr uint128_portable operator-(uint128_portable a, const uint128_portable& b) {
        return a -= b;
    }

    /// Shifts; shifting by 128 or more bits gives 0.
    constexpr uint128_portable operator<<(u64_operand count) const {
        const uint64_t n = count.value();
        if (n == 0)
            return *this;
        if (n >= 128)
            return {};
        if (n >= 64)
            return uint128_portable{lo_ << (n - 64), uint64_t{0}};
        return uint128_portable{(hi_ << n) | (lo_ >> (64 - n)), lo_ << n};
    }
    constexpr uint128_portable operator>>(u64_operand count) const {
        const uint64_t n = count.value();
        if (n == 0)
            return *this;
        if (n >= 128)
            return {};
        if (n >= 64)
            return uint128_portable{uint64_t{0}, hi_ >> (n - 64)};
        return uint128_portable{hi_ >> n, (lo_ >> n) | (hi_ << (64 - n))};
    }
    constexpr uint128_portable& operator<<=(u64_operand n) { return *this = *this << n; }
    constexpr uint128_portable& operator>>=(u64_operand n) { return *this = *this >> n; }

    /// Multiplication by a 64-bit value, wrapping modulo 2^128.
    constexpr uint128_portable operator*(u64_operand f) const {
        auto p = mul_64_64(lo_, f.value());
        p.hi_ += hi_ * f.value();
        return p;
    }
    constexpr uint128_portable& operator*=(u64_operand f) { return *this = *this * f; }

    /// Division and remainder by a non-zero 64-bit value.
    constexpr uint128_portable operator/(u64_operand d) const {
        uint64_t rem;
        return divmod(*this, d.value(), rem);
    }
    constexpr uint128_portable& operator/=(u64_operand d) { return *this = *this / d; }
    constexpr uint64_t operator%(u64_operand d) const {
        uint64_t rem;
        divmod(*this, d.value(), rem);
        return rem;
    }

    /// Returns ⌊x·f / 2^64⌋: the high 128 bits of the 192-bit product of this value and `f`.
    constexpr uint128_portable mul_frac(u64_operand f) const {
        return mul_64_64(hi_, f.value()) + mul_64_64(lo_, f.value()).hi_;
    }

    /// The value as 16 big-endian bytes, and back.
    constexpr std::array<std::byte, 16> to_be() const {
        std::array<std::byte, 16> out{};
        for (int i = 0; i < 8; i++) {
            out[7 - i] = static_cast<std::byte>(hi_ >> (8 * i));
            out[15 - i] = static_cast<std::byte>(lo_ >> (8 * i));
        }
        return out;
    }
    static constexpr uint128_portable from_be(std::span<const std::byte, 16> in) {
        uint64_t hi = 0, lo = 0;
        for (int i = 0; i < 8; i++) {
            hi = (hi << 8) | static_cast<uint64_t>(in[i]);
            lo = (lo << 8) | static_cast<uint64_t>(in[8 + i]);
        }
        return uint128_portable{hi, lo};
    }
};

}  // namespace oxen::detail
