#pragma once

// What the two uint128 implementations (common/uint128.h and common/uint128_portable.h) share.

#include <concepts>
#include <cstdint>

namespace oxen::detail {

// The types accepted as runtime values wherever a uint128 takes a (up to) 64-bit value.  bool and
// the character types (whose signedness varies by platform, for plain char) are excluded because
// they aren't numbers.
template <typename T>
concept unsigned_up_to_64 =
        std::unsigned_integral<T> && sizeof(T) <= sizeof(uint64_t) && !std::same_as<T, bool> &&
        !std::same_as<T, char> && !std::same_as<T, wchar_t> && !std::same_as<T, char8_t> &&
        !std::same_as<T, char16_t> && !std::same_as<T, char32_t>;

// Signed types are accepted only as non-negative compile-time constants (such as the literal
// in `x + 1`), never as runtime values.
template <typename T>
concept signed_up_to_64 = std::signed_integral<T> && sizeof(T) <= sizeof(uint64_t) &&
                          !std::same_as<T, char> && !std::same_as<T, wchar_t>;

// Deliberately declared but never defined, and not constexpr: calling it from the consteval
// constructor below makes a negative constant a compile error whose message names this function.
void negative_value_given_as_unsigned_uint128_operand();

/// A 64-bit operand of a uint128 operation (multiplier, divisor, shift count, mul_frac factor,
/// or a (hi, lo) half): any `unsigned_up_to_64` value, or a non-negative signed constant.  A
/// negative constant is a compile error, and so is a runtime signed value (the signed
/// constructor is consteval).
class u64_operand {
    uint64_t v_;

  public:
    template <unsigned_up_to_64 T>
    constexpr u64_operand(T v) : v_{v} {}

    template <signed_up_to_64 T>
    consteval u64_operand(T v) : v_{static_cast<uint64_t>(v)} {
        if (v < 0)
            negative_value_given_as_unsigned_uint128_operand();
    }

    constexpr uint64_t value() const { return v_; }
};

}  // namespace oxen::detail
