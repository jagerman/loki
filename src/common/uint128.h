#pragma once

#include <array>
#include <cassert>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <span>

#include "uint128_detail.h"

// oxen::uint128, an unsigned 128-bit integer: `unsigned __int128` where the compiler has it, and
// two 64-bit halves otherwise; both have the same interface and results.
//
// - Constructs implicitly from unsigned integers of up to 64 bits and from non-negative signed
//   constants such as literals (so `x + 1` and `x == 0` work), or explicitly from (hi, lo)
//   halves.  A negative constant, a runtime signed value, bool and the character types don't
//   compile, so a signed value can never silently wrap.
// - `+`, `-` and `* uint64_t` wrap modulo 2^128, so an underflow gives a value with the top bit
//   set (`hi() >> 63`).  There is deliberately no 128 × 128 multiplication.
// - `/` and `%` take a non-zero 64-bit divisor; `%` gives a uint64_t.
// - Shifts by a count of 128 or more give 0.
// - Every 64-bit operand (multiplier, divisor, shift count, mul_frac factor, (hi, lo) half) is a
//   `detail::u64_operand`, which accepts the same values: unsigned integers of up to 64 bits and
//   non-negative signed constants.
// - common/uint128_format.h makes it formattable with fmt, as its decimal value.

#ifdef __SIZEOF_INT128__

namespace oxen {

namespace detail {

    /// Unsigned 128-bit integer wrapping the compiler's `unsigned __int128`, with exactly the
    /// interface of uint128_portable in common/uint128_portable.h, so that code can only use what
    /// both provide.  See `oxen::uint128` for the semantics.
    class uint128_native {
        unsigned __int128 v_ = 0;

        static constexpr uint128_native raw(unsigned __int128 v) {
            uint128_native x;
            x.v_ = v;
            return x;
        }

      public:
        /// Constructs a zero value.
        constexpr uint128_native() = default;

        /// Implicitly constructs from an unsigned integer of up to 64 bits.
        template <unsigned_up_to_64 T>
        constexpr uint128_native(T v) : v_{v} {}

        /// Implicitly constructs from a non-negative signed constant (such as a literal).
        template <signed_up_to_64 T>
        consteval uint128_native(T v) : uint128_native{u64_operand{v}.value()} {}

        /// Constructs the value `hi`·2^64 + `lo`.
        constexpr explicit uint128_native(u64_operand hi, u64_operand lo) :
                v_{static_cast<unsigned __int128>(hi.value()) << 64 | lo.value()} {}

        /// The high and low 64 bits of the value.
        constexpr uint64_t hi() const { return static_cast<uint64_t>(v_ >> 64); }
        constexpr uint64_t lo() const { return static_cast<uint64_t>(v_); }

        /// Returns the value as a uint64_t; the value must fit (that is, `hi()` must be 0).
        constexpr uint64_t to_u64() const {
            assert(hi() == 0);
            return lo();
        }

        friend constexpr bool operator==(const uint128_native&, const uint128_native&) = default;
        friend constexpr std::strong_ordering operator<=>(
                const uint128_native&, const uint128_native&) = default;

        /// Addition and subtraction, wrapping modulo 2^128.
        constexpr uint128_native& operator+=(uint128_native x) {
            v_ += x.v_;
            return *this;
        }
        constexpr uint128_native& operator-=(uint128_native x) {
            v_ -= x.v_;
            return *this;
        }
        friend constexpr uint128_native operator+(uint128_native a, const uint128_native& b) {
            return a += b;
        }
        friend constexpr uint128_native operator-(uint128_native a, const uint128_native& b) {
            return a -= b;
        }

        /// Shifts; shifting by 128 or more bits gives 0.
        constexpr uint128_native operator<<(u64_operand n) const {
            return raw(n.value() >= 128 ? 0 : v_ << n.value());
        }
        constexpr uint128_native operator>>(u64_operand n) const {
            return raw(n.value() >= 128 ? 0 : v_ >> n.value());
        }
        constexpr uint128_native& operator<<=(u64_operand n) { return *this = *this << n; }
        constexpr uint128_native& operator>>=(u64_operand n) { return *this = *this >> n; }

        /// Multiplication by a 64-bit value, wrapping modulo 2^128.
        constexpr uint128_native operator*(u64_operand f) const { return raw(v_ * f.value()); }
        constexpr uint128_native& operator*=(u64_operand f) { return *this = *this * f; }

        /// Division and remainder by a non-zero 64-bit value.
        constexpr uint128_native operator/(u64_operand d) const {
            assert(d.value() != 0);
            return raw(v_ / d.value());
        }
        constexpr uint64_t operator%(u64_operand d) const {
            assert(d.value() != 0);
            return static_cast<uint64_t>(v_ % d.value());
        }

        /// Returns ⌊x·f / 2^64⌋: the high 128 bits of the 192-bit product of this value and `f`.
        constexpr uint128_native mul_frac(u64_operand f) const {
            const unsigned __int128 f128 = f.value();
            return raw((v_ >> 64) * f128 + (static_cast<unsigned __int128>(lo()) * f128 >> 64));
        }

        /// The value as 16 big-endian bytes, and back.
        constexpr std::array<std::byte, 16> to_be() const {
            std::array<std::byte, 16> out{};
            for (int i = 0; i < 16; i++)
                out[15 - i] = static_cast<std::byte>(v_ >> (8 * i));
            return out;
        }
        static constexpr uint128_native from_be(std::span<const std::byte, 16> in) {
            unsigned __int128 v = 0;
            for (int i = 0; i < 16; i++)
                v = (v << 8) | static_cast<unsigned __int128>(in[i]);
            return raw(v);
        }
    };

}  // namespace detail

/// Unsigned 128-bit integer; see the top of this file.
using uint128 = detail::uint128_native;

}  // namespace oxen

#else

#include "uint128_portable.h"

namespace oxen {
/// Unsigned 128-bit integer; see the top of this file.
using uint128 = detail::uint128_portable;
}  // namespace oxen

#endif
