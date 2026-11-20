#include "common/uint128.h"

#include <fmt/format.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <random>
#include <string>
#include <type_traits>

#include "common/uint128_format.h"
#include "common/uint128_portable.h"
#include "gtest/gtest.h"

using oxen::detail::uint128_portable;
#ifdef __SIZEOF_INT128__
using oxen::detail::uint128_native;
#endif

namespace oxen::detail {
// gtest finds these by ADL to print values in failure messages.
void PrintTo(const uint128_portable& x, std::ostream* os) {
    *os << fmt::format("{}", x);
}
#ifdef __SIZEOF_INT128__
void PrintTo(const uint128_native& x, std::ostream* os) {
    *os << fmt::format("{}", x);
}
#endif
}  // namespace oxen::detail

namespace {

constexpr uint64_t MAX64 = ~uint64_t{0};
constexpr uint64_t BIT63 = uint64_t{1} << 63;

// 0x0123456789abcdef'fedcba9876543210: every nibble different, and both halves non-trivial.
template <typename T>
constexpr T pattern() {
    return T{0x0123456789abcdefu, 0xfedcba9876543210u};
}

template <typename T>
class uint128_impl : public ::testing::Test {};

#ifdef __SIZEOF_INT128__
using Impls = ::testing::Types<uint128_portable, uint128_native>;
#else
using Impls = ::testing::Types<uint128_portable>;
#endif

struct ImplName {
    template <typename T>
    static std::string GetName(int) {
        if constexpr (std::is_same_v<T, uint128_portable>)
            return "portable";
        else
            return "native";
    }
};

TYPED_TEST_SUITE(uint128_impl, Impls, ImplName);

template <typename T, typename U>
concept can_add = requires(T t, U u) {
    { t + u } -> std::same_as<T>;
};
template <typename T, typename U>
concept can_mul = requires(T t, U u) {
    { (t * u) } -> std::same_as<T>;
};
template <typename T, typename U>
concept can_div = requires(T t, U u) {
    { t / u } -> std::same_as<T>;
};
template <typename T, typename U>
concept can_mod = requires(T t, U u) {
    { t % u } -> std::same_as<uint64_t>;
};
template <typename T, typename U>
concept can_shift = requires(T t, U u) {
    { t << u } -> std::same_as<T>;
    { t >> u } -> std::same_as<T>;
};
template <typename T, typename U>
concept can_mul_frac = requires(T t, U u) {
    { t.mul_frac(u) } -> std::same_as<T>;
};

// Whether the constant V is accepted in each operand position.  Each expression is evaluated in a
// template argument, so that V failing its consteval conversion (by being negative) makes the
// requirement unsatisfied instead of making the program ill-formed.
template <typename T, auto V>
concept const_construct = requires { typename std::bool_constant<(T{V} == T{V})>; };
template <typename T, auto V>
concept const_hi = requires { typename std::bool_constant<(T{V, 0u} == T{V, 0u})>; };
template <typename T, auto V>
concept const_lo = requires { typename std::bool_constant<(T{0u, V} == T{0u, V})>; };
template <typename T, auto V>
concept const_add = requires { typename std::bool_constant<((T{} + V) == (T{} + V))>; };
template <typename T, auto V>
concept const_eq = requires { typename std::bool_constant<(T{} == V)>; };
template <typename T, auto V>
concept const_mul = requires { typename std::bool_constant<((T{} * V) == T{})>; };
template <typename T, auto V>
concept const_mul_assign = requires { typename std::bool_constant<((T{} *= V) == T{})>; };
template <typename T, auto V>
concept const_div = requires { typename std::bool_constant<((T{} / V) == T{})>; };
template <typename T, auto V>
concept const_div_assign = requires { typename std::bool_constant<((T{} /= V) == T{})>; };
template <typename T, auto V>
concept const_mod = requires { typename std::bool_constant<((T{} % V) == 0u)>; };
template <typename T, auto V>
concept const_shl = requires { typename std::bool_constant<((T{} << V) == T{})>; };
template <typename T, auto V>
concept const_shr = requires { typename std::bool_constant<((T{} >> V) == T{})>; };
template <typename T, auto V>
concept const_shift_assign =
        requires { typename std::bool_constant<((T{} <<= V) == (T{} >>= V))>; };
template <typename T, auto V>
concept const_mul_frac = requires { typename std::bool_constant<(T{}.mul_frac(V) == T{})>; };

template <typename T, auto V>
concept const_everywhere =
        const_construct<T, V> && const_hi<T, V> && const_lo<T, V> && const_add<T, V> &&
        const_eq<T, V> && const_mul<T, V> && const_mul_assign<T, V> && const_div<T, V> &&
        const_div_assign<T, V> && const_mod<T, V> && const_shl<T, V> && const_shr<T, V> && const_shift_assign<T, V> &&
        const_mul_frac<T, V>;
template <typename T, auto V>
concept const_nowhere =
        !const_construct<T, V> && !const_hi<T, V> && !const_lo<T, V> && !const_add<T, V> &&
        !const_eq<T, V> && !const_mul<T, V> && !const_mul_assign<T, V> && !const_div<T, V> &&
        !const_div_assign<T, V> && !const_mod<T, V> && !const_shl<T, V> && !const_shr<T, V> && !const_shift_assign<T, V> &&
        !const_mul_frac<T, V>;

TYPED_TEST(uint128_impl, construction) {
    using T = TypeParam;

    EXPECT_EQ(T{}.hi(), 0u);
    EXPECT_EQ(T{}.lo(), 0u);
    EXPECT_EQ(T{uint8_t{200}}.lo(), 200u);
    EXPECT_EQ(T{uint16_t{65535}}.lo(), 65535u);
    EXPECT_EQ(T{uint32_t{4000000000}}.lo(), 4000000000u);
    T from64 = MAX64;
    EXPECT_EQ(from64.hi(), 0u);
    EXPECT_EQ(from64.lo(), MAX64);
    T halves{5u, 7u};
    EXPECT_EQ(halves.hi(), 5u);
    EXPECT_EQ(halves.lo(), 7u);

    static_assert(std::is_convertible_v<uint64_t, T>);
    static_assert(std::is_convertible_v<unsigned char, T>);
    static_assert(std::is_convertible_v<unsigned int, T>);
    static_assert(!std::is_constructible_v<T, bool>);
    static_assert(!std::is_constructible_v<T, char>);
    static_assert(!std::is_constructible_v<T, char32_t>);
    static_assert(!std::is_constructible_v<T, double>);
    static_assert(std::is_constructible_v<T, uint64_t, uint32_t>);
    static_assert(!std::is_constructible_v<T, uint64_t, bool>);
    static_assert(!std::is_constructible_v<T, char, uint64_t>);

    static_assert(can_add<T, unsigned> && !can_add<T, bool> && !can_add<T, char>);
    static_assert(can_mul<T, uint64_t> && !can_mul<T, bool> && !can_mul<T, double>);
    static_assert(can_div<T, uint64_t> && !can_div<T, char>);
    static_assert(can_mod<T, uint64_t> && !can_mod<T, bool>);
    static_assert(can_shift<T, unsigned> && !can_shift<T, bool>);
    static_assert(can_mul_frac<T, uint64_t> && !can_mul_frac<T, char>);
    // There is no 128 × 128 multiplication or division:
    static_assert(!can_mul<T, T> && !can_div<T, T> && !can_mod<T, T>);

    // Non-negative signed constants are accepted in every operand position, and negative ones in
    // none.  (A signed runtime value doesn't compile in any of them either, but that can't be
    // checked here: an expression in a requires-expression is unevaluated, so its consteval
    // conversion is never checked.)
    static_assert(const_everywhere<T, 1>);
    static_assert(const_everywhere<T, int64_t{7}>);
    static_assert(const_everywhere<T, static_cast<signed char>(3)>);
    static_assert(const_nowhere<T, -1>);
    static_assert(const_nowhere<T, int64_t{-1}>);
    static_assert(const_nowhere<T, std::numeric_limits<int64_t>::min()>);
    static_assert(const_nowhere<T, static_cast<short>(-5)>);
}

TYPED_TEST(uint128_impl, signed_constants) {
    using T = TypeParam;
    const T x{5u};

    EXPECT_EQ(x + 1, T{6u});
    EXPECT_EQ(1 + x, T{6u});
    EXPECT_EQ(x - 5, T{});
    EXPECT_TRUE(T{} == 0);
    EXPECT_TRUE(x > 4 && x < 6);
    EXPECT_EQ(x * 2, T{10u});
    EXPECT_EQ(T{123u} / 10, T{12u});
    EXPECT_EQ(T{123u} % 10, 3u);
    EXPECT_EQ(T{1u} << 64, T(1u, 0u));
    EXPECT_EQ(T(1u, 0u) >> 64, T{1u});
    EXPECT_EQ(T(1u, 0u).mul_frac(1), T{1u});
    EXPECT_EQ(T(1, 0), T(1u, 0u));
    EXPECT_EQ(T(0, 9), T{9u});
    EXPECT_EQ(T{int64_t{5}}, x);
    constexpr short c = 300;
    EXPECT_EQ(T{c}, T{300u});

    T y = 7;
    y += 1;
    y -= 2;
    y *= 3;
    y <<= 2;
    y >>= 3;
    EXPECT_EQ(y, T{9u});

    static_assert(T{5} + 1 == 6);
    static_assert(T{1, 0} == T(1u, 0u));
    static_assert((T{1} << 64) == T(1u, 0u));
    static_assert(T(1u, 0u).mul_frac(1) == 1);
    static_assert(T{123} / 10 == 12 && T{123} % 10 == 3);
}

TYPED_TEST(uint128_impl, constexpr_evaluation) {
    using T = TypeParam;
    static_assert(T{} == T{0u});
    static_assert((T{1u} << 64u) == T{1u, 0u});
    static_assert((T{1u, 0u} >> 1u).lo() == BIT63);
    static_assert(T{MAX64} + T{1u} == T{1u, 0u});
    static_assert(T{1u, 0u} - T{1u} == T{MAX64});
    static_assert(T{MAX64} * MAX64 == T{MAX64 - 1, 1u});
    static_assert(T{1u, 0u} / 3u == T{0x5555555555555555u});
    static_assert(T{1u, 0u} % 3u == 1u);
    static_assert(T{MAX64, MAX64}.mul_frac(BIT63) == T{MAX64 >> 1, MAX64});
    static_assert(T{42u}.to_u64() == 42u);
    static_assert(T::from_be(pattern<T>().to_be()) == pattern<T>());
    static_assert(T{1u} < T{1u, 0u});
}

TYPED_TEST(uint128_impl, add_subtract) {
    using T = TypeParam;
    const T max{MAX64, MAX64};

    EXPECT_EQ(T{} + T{}, T{});
    EXPECT_EQ(T{2u} + T{3u}, T{5u});
    // Carry and borrow across the halves:
    EXPECT_EQ(T{MAX64} + T{1u}, T(1u, 0u));
    EXPECT_EQ(T(0u, MAX64) + T(0u, MAX64), T(1u, MAX64 - 1));
    EXPECT_EQ(T(1u, 0u) - T{1u}, T{MAX64});
    EXPECT_EQ(T(5u, 3u) - T(2u, 4u), T(2u, MAX64));
    // Wrapping:
    EXPECT_EQ(max + T{1u}, T{});
    EXPECT_EQ(max + max, T(MAX64, MAX64 - 1));
    EXPECT_EQ(T{} - T{1u}, max);
    EXPECT_EQ(T{3u} - T{5u}, T(MAX64, MAX64 - 1));
    // An underflow leaves the top bit set:
    EXPECT_EQ((T{3u} - T{5u}).hi() >> 63, 1u);
    EXPECT_EQ((T{5u} - T{3u}).hi() >> 63, 0u);
    // Implicit conversion of the other operand:
    EXPECT_EQ(T(1u, 0u) - 1u, T{MAX64});
    EXPECT_EQ(1u + T{MAX64}, T(1u, 0u));

    T x{MAX64};
    x += T{1u};
    EXPECT_EQ(x, T(1u, 0u));
    x -= T(0u, 2u);
    EXPECT_EQ(x, T{MAX64 - 1});
    x -= T(1u, 0u);
    EXPECT_EQ(x, max - T{1u});

    // Adding or subtracting a value to or from itself, with a carry out of the low half:
    T self{BIT63};
    self += self;
    EXPECT_EQ(self, T(1u, 0u));
    self = pattern<T>();
    self += self;
    EXPECT_EQ(self, T(0x02468acf13579bdfu, 0xfdb97530eca86420u));
    self = max;
    self += self;
    EXPECT_EQ(self, T(MAX64, MAX64 - 1));
    self = pattern<T>();
    self -= self;
    EXPECT_EQ(self, T{});
    self = max;
    self -= self;
    EXPECT_EQ(self, T{});
}

TYPED_TEST(uint128_impl, comparison) {
    using T = TypeParam;
    EXPECT_TRUE(T{} == T{0u});
    EXPECT_TRUE(T{1u} != T(1u, 1u));
    EXPECT_TRUE(T{MAX64} < T(1u, 0u));
    EXPECT_TRUE(T(1u, 0u) > T{MAX64});
    EXPECT_TRUE(T(1u, 5u) < T(2u, 0u));
    EXPECT_TRUE(T(2u, 5u) > T(2u, 4u));
    EXPECT_TRUE(T(2u, 5u) <= T(2u, 5u));
    EXPECT_TRUE(T(2u, 5u) >= T(2u, 5u));
    EXPECT_EQ(T(3u, 0u) <=> T(2u, MAX64), std::strong_ordering::greater);
    EXPECT_EQ(T(3u, 0u) <=> T(3u, 0u), std::strong_ordering::equal);
    EXPECT_EQ(T{0u} <=> T(MAX64, MAX64), std::strong_ordering::less);
    EXPECT_TRUE(T{7u} == 7u);
}

TYPED_TEST(uint128_impl, shifts) {
    using T = TypeParam;
    const T max{MAX64, MAX64};
    const T one{1u};

    EXPECT_EQ(one << 0u, one);
    EXPECT_EQ(one << 63u, T{BIT63});
    EXPECT_EQ(one << 64u, T(1u, 0u));
    EXPECT_EQ(one << 65u, T(2u, 0u));
    EXPECT_EQ(one << 127u, T(BIT63, 0u));
    EXPECT_EQ(max << 0u, max);
    EXPECT_EQ(max << 63u, T(MAX64, BIT63));
    EXPECT_EQ(max << 64u, T(MAX64, 0u));
    EXPECT_EQ(max << 65u, T(MAX64 - 1, 0u));
    EXPECT_EQ(max << 127u, T(BIT63, 0u));

    EXPECT_EQ(max >> 0u, max);
    EXPECT_EQ(max >> 63u, T(1u, MAX64));
    EXPECT_EQ(max >> 64u, T{MAX64});
    EXPECT_EQ(max >> 65u, T{MAX64 >> 1});
    EXPECT_EQ(max >> 127u, one);
    EXPECT_EQ(T(BIT63, 0u) >> 63u, T(1u, 0u));
    EXPECT_EQ(T(BIT63, 0u) >> 64u, T{BIT63});
    EXPECT_EQ(T(BIT63, 0u) >> 65u, T{BIT63 >> 1});
    EXPECT_EQ(T(BIT63, 0u) >> 127u, one);

    // Bits move across the halves:
    EXPECT_EQ(pattern<T>() << 4u, T(0x123456789abcdeffu, 0xedcba98765432100u));
    EXPECT_EQ(pattern<T>() >> 4u, T(0x00123456789abcdeu, 0xffedcba987654321u));

    // Shifting by 128 or more gives 0:
    for (uint64_t n : {uint64_t{128}, uint64_t{129}, uint64_t{1000}, MAX64}) {
        EXPECT_EQ(max << n, T{});
        EXPECT_EQ(max >> n, T{});
    }

    // Any unsigned type works as the count:
    EXPECT_EQ(one << uint8_t{64}, T(1u, 0u));
    EXPECT_EQ(max >> uint16_t{127}, one);

    T x = one;
    x <<= 100u;
    EXPECT_EQ(x, T(uint64_t{1} << 36, 0u));
    x >>= 99u;
    EXPECT_EQ(x, T{2u});
    x <<= 128u;
    EXPECT_EQ(x, T{});
}

TYPED_TEST(uint128_impl, multiply) {
    using T = TypeParam;
    const T max{MAX64, MAX64};

    EXPECT_EQ(T{} * MAX64, T{});
    EXPECT_EQ(pattern<T>() * 0u, T{});
    EXPECT_EQ(pattern<T>() * 1u, pattern<T>());
    EXPECT_EQ(T{MAX64} * MAX64, T(MAX64 - 1, 1u));
    EXPECT_EQ(T(1u, 0u) * MAX64, T(MAX64, 0u));
    // Carry from the low product into the high half:
    EXPECT_EQ(T(1u, MAX64) * 2u, T(3u, MAX64 - 1));
    EXPECT_EQ(pattern<T>() * 1000003u, T(0x7530eca8641eb473u, 0x8acf13579be13a30u));
    EXPECT_EQ(pattern<T>() * 0x9e3779b97f4a7c15u, T(0xaa171d7ccb259b9au, 0x5534de8ee5c7db50u));
    // Wrapping:
    EXPECT_EQ(T(BIT63, 0u) * 2u, T{});
    EXPECT_EQ(max * 2u, T(MAX64, MAX64 - 1));
    EXPECT_EQ(max * MAX64, T(MAX64, 1u));

    T x{MAX64};
    x *= MAX64;
    EXPECT_EQ(x, T(MAX64 - 1, 1u));
    x *= uint8_t{2};
    EXPECT_EQ(x, T(MAX64 - 3, 2u));
}

TYPED_TEST(uint128_impl, divide) {
    using T = TypeParam;
    const T max{MAX64, MAX64};

    EXPECT_EQ(pattern<T>() / 1u, pattern<T>());
    EXPECT_EQ(pattern<T>() % 1u, 0u);
    EXPECT_EQ(T{5u} / 7u, T{});
    EXPECT_EQ(T{5u} % 7u, 5u);
    EXPECT_EQ(max / MAX64, T(1u, 1u));
    EXPECT_EQ(max % MAX64, 0u);
    EXPECT_EQ(max / 2u, T(MAX64 >> 1, MAX64));
    EXPECT_EQ(max % 2u, 1u);
    EXPECT_EQ(max / 10u, T(0x1999999999999999u, 0x9999999999999999u));
    EXPECT_EQ(max % 10u, 5u);
    EXPECT_EQ(T(1u, 0u) / 3u, T{0x5555555555555555u});
    EXPECT_EQ(T(1u, 0u) % 3u, 1u);
    // A divisor with its top bit set (no normalization shift):
    EXPECT_EQ(max / BIT63, T(1u, MAX64));
    EXPECT_EQ(max % BIT63, BIT63 - 1);
    EXPECT_EQ(T(1u, 0u) / (BIT63 + 1), T{1u});
    EXPECT_EQ(T(1u, 0u) % (BIT63 + 1), BIT63 - 1);
    EXPECT_EQ(pattern<T>() / (BIT63 + 1), T{0x02468acf13579bdfu});
    EXPECT_EQ(pattern<T>() % (BIT63 + 1), 0x7c962fc962fc9631u);
    EXPECT_EQ(pattern<T>() / 0xfedcba9876543210u, T{0x0124924924924924u});
    EXPECT_EQ(pattern<T>() % 0xfedcba9876543210u, 0x7e3649cb031697d0u);
    // Divisors around the 32-bit digit boundary:
    EXPECT_EQ(pattern<T>() / 0xffffffffu, T(0x0000000001234567u, 0x8acf135789abcdf0u));
    EXPECT_EQ(pattern<T>() % 0xffffffffu, 0u);
    EXPECT_EQ(pattern<T>() / 0x100000000u, T(0x0000000001234567u, 0x89abcdeffedcba98u));
    EXPECT_EQ(pattern<T>() % 0x100000000u, 0x76543210u);
    EXPECT_EQ(pattern<T>() / 0x100000001u, T(0x0000000001234567u, 0x8888888876543210u));
    EXPECT_EQ(pattern<T>() % 0x100000001u, 0u);
    EXPECT_EQ(pattern<T>() / 1000003u, T(0x0000001316b424bcu, 0xa319e89b84625d1au));
    EXPECT_EQ(pattern<T>() % 1000003u, 0xf2042u);
}

TYPED_TEST(uint128_impl, mul_frac) {
    using T = TypeParam;
    const T max{MAX64, MAX64};

    for (uint64_t f : {uint64_t{0}, uint64_t{1}, BIT63, MAX64})
        EXPECT_EQ(T{}.mul_frac(f), T{});
    EXPECT_EQ(pattern<T>().mul_frac(0u), T{});
    EXPECT_EQ(max.mul_frac(0u), T{});
    // f = 1 is x / 2^64, and f = 2^63 is x / 2:
    EXPECT_EQ(pattern<T>().mul_frac(1u), T{0x0123456789abcdefu});
    EXPECT_EQ(max.mul_frac(1u), T{MAX64});
    EXPECT_EQ(T{MAX64}.mul_frac(1u), T{});
    EXPECT_EQ(pattern<T>().mul_frac(BIT63), T(0x0091a2b3c4d5e6f7u, 0xff6e5d4c3b2a1908u));
    EXPECT_EQ(max.mul_frac(BIT63), max >> 1u);
    EXPECT_EQ(T{1u}.mul_frac(BIT63), T{});
    // f = 2^64 - 1 is x - ⌈x / 2^64⌉:
    EXPECT_EQ(pattern<T>().mul_frac(MAX64), T(0x0123456789abcdefu, 0xfdb97530eca86420u));
    EXPECT_EQ(max.mul_frac(MAX64), T(MAX64 - 1, MAX64));
    EXPECT_EQ(T(1u, 0u).mul_frac(MAX64), T{MAX64});
    EXPECT_EQ(T{MAX64}.mul_frac(MAX64), T{MAX64 - 1});
    EXPECT_EQ(T{1u}.mul_frac(MAX64), T{});
    EXPECT_EQ(
            pattern<T>().mul_frac(0x9e3779b97f4a7c15u),
            T(0x00b403f44f128915u, 0xaa171d7ccb259b9au));
}

TYPED_TEST(uint128_impl, halves_and_narrowing) {
    using T = TypeParam;
    EXPECT_EQ(pattern<T>().hi(), 0x0123456789abcdefu);
    EXPECT_EQ(pattern<T>().lo(), 0xfedcba9876543210u);
    EXPECT_EQ(T{}.to_u64(), 0u);
    EXPECT_EQ(T{MAX64}.to_u64(), MAX64);
    EXPECT_EQ((T(1u, 0u) - T{1u}).to_u64(), MAX64);
}

TYPED_TEST(uint128_impl, big_endian) {
    using T = TypeParam;

    std::array<std::byte, 16> expected;
    for (size_t i = 0; i < 16; i++)
        expected[i] = static_cast<std::byte>(i + 1);
    const T x{0x0102030405060708u, 0x090a0b0c0d0e0f10u};
    EXPECT_EQ(x.to_be(), expected);
    EXPECT_EQ(T::from_be(expected), x);

    auto two64 = T(1u, 0u).to_be();
    for (size_t i = 0; i < 16; i++)
        EXPECT_EQ(two64[i], std::byte{i == 7 ? uint8_t{1} : uint8_t{0}}) << "byte " << i;
    EXPECT_EQ(T{1u}.to_be()[15], std::byte{1});
    EXPECT_EQ(T(BIT63, 0u).to_be()[0], std::byte{0x80});

    for (const T& v :
         {T{}, T{1u}, T{MAX64}, T(1u, 0u), T(BIT63, 0u), T(MAX64, MAX64), pattern<T>()})
        EXPECT_EQ(T::from_be(v.to_be()), v);

    // Big-endian bytes order as the values do (which is what makes SQLite blobs sort numerically):
    const T ordered[] = {
            T{},
            T{1u},
            T{MAX64},
            T(1u, 0u),
            T(1u, 1u),
            pattern<T>(),
            T(BIT63, 0u),
            T(MAX64, MAX64)};
    for (size_t i = 0; i + 1 < std::size(ordered); i++) {
        auto a = ordered[i].to_be(), b = ordered[i + 1].to_be();
        EXPECT_TRUE(std::ranges::lexicographical_compare(a, b)) << "at " << i;
    }
}

TYPED_TEST(uint128_impl, big_endian_minimal) {
    using T = TypeParam;

    EXPECT_TRUE(oxen::to_be_minimal(T{}).span().empty());
    EXPECT_EQ(oxen::from_be_minimal<T>({}), T{});

    struct case_t {
        T value;
        size_t size;
    };
    for (const auto& [v, size] :
         {case_t{T{1u}, 1},
          case_t{T{255u}, 1},
          case_t{T{256u}, 2},
          case_t{T{MAX64}, 8},
          case_t{T(1u, 0u), 9},
          case_t{T(MAX64, MAX64), 16}}) {
        auto enc = oxen::to_be_minimal(v);
        auto bytes = enc.span();
        ASSERT_EQ(bytes.size(), size) << fmt::format("{}", v);
        EXPECT_NE(bytes.front(), std::byte{0}) << fmt::format("{}", v);
        const auto full = v.to_be();
        EXPECT_TRUE(std::ranges::equal(bytes, std::span{full}.last(size))) << fmt::format("{}", v);
        EXPECT_EQ(oxen::from_be_minimal<T>(bytes), v);
    }
    EXPECT_EQ(oxen::to_be_minimal(T{256u}).span()[0], std::byte{1});

    // Each value has only the one encoding: a leading zero byte, or more than 16 bytes, is rejected
    const std::array<std::byte, 2> leading_zero{std::byte{0}, std::byte{1}};
    EXPECT_EQ(oxen::from_be_minimal<T>(leading_zero), std::nullopt);
    std::array<std::byte, 17> too_long{};
    too_long[0] = std::byte{1};
    EXPECT_EQ(oxen::from_be_minimal<T>(too_long), std::nullopt);

    static_assert(oxen::to_be_minimal(T(1u, 0u)).size == 9);
    static_assert(
            oxen::from_be_minimal<T>(oxen::to_be_minimal(pattern<T>()).span()) == pattern<T>());
}

TYPED_TEST(uint128_impl, format) {
    using T = TypeParam;
    EXPECT_EQ(fmt::format("{}", T{}), "0");
    EXPECT_EQ(fmt::format("{}", T{7u}), "7");
    EXPECT_EQ(fmt::format("{}", T{MAX64}), "18446744073709551615");
    EXPECT_EQ(fmt::format("{}", T(1u, 0u)), "18446744073709551616");
    // 10^19 and its neighbours, where the formatting moves to a second 19-digit chunk:
    EXPECT_EQ(fmt::format("{}", T{9'999'999'999'999'999'999u}), "9999999999999999999");
    EXPECT_EQ(fmt::format("{}", T{10'000'000'000'000'000'000u}), "10000000000000000000");
    EXPECT_EQ(fmt::format("{}", T{10'000'000'000'000'000'005u}), "10000000000000000005");
    EXPECT_EQ(fmt::format("{}", pattern<T>()), "1512366075204170947332355369683137040");
    EXPECT_EQ(fmt::format("{}", T(BIT63, 0u)), "170141183460469231731687303715884105728");
    EXPECT_EQ(fmt::format("{}", T(MAX64, MAX64)), "340282366920938463463374607431768211455");
    EXPECT_EQ(fmt::format("{:>5}", T{42u}), "   42");
}

TEST(uint128, alias) {
#ifdef __SIZEOF_INT128__
    static_assert(std::is_same_v<oxen::uint128, uint128_native>);
#else
    static_assert(std::is_same_v<oxen::uint128, uint128_portable>);
#endif
    static_assert(sizeof(oxen::uint128) == 16);
    oxen::uint128 x = 5u;
    x *= 3u;
    EXPECT_EQ(fmt::format("{}", x), "15");
}

#ifdef __SIZEOF_INT128__

using u128 = unsigned __int128;

template <typename T>
u128 raw(const T& x) {
    return static_cast<u128>(x.hi()) << 64 | x.lo();
}

template <typename T>
T make(u128 r) {
    return T{static_cast<uint64_t>(r >> 64), static_cast<uint64_t>(r)};
}

// The results of every operation, as plain values so that the implementations (and the raw
// unsigned __int128 arithmetic) can be compared directly.
struct results {
    u128 add, sub, add_assign, sub_assign, add_self, sub_self;
    bool eq, ne, lt;
    std::strong_ordering cmp = std::strong_ordering::equal;
    u128 shl, shr, shl_assign, shr_assign;
    u128 mul, mul_assign, div, div_assign, mul_frac;
    uint64_t mod, hi, lo, to_u64;
    std::array<std::byte, 16> be;
    u128 from_be;
    bool be_lt;
    std::string dec;

    bool operator==(const results&) const = default;
};

template <typename T>
results compute(u128 a, u128 b, uint64_t f, uint64_t d, unsigned n) {
    const T x = make<T>(a), y = make<T>(b);
    results r;
    r.add = raw(x + y);
    r.sub = raw(x - y);
    T t = x;
    t += y;
    r.add_assign = raw(t);
    t = x;
    t -= y;
    r.sub_assign = raw(t);
    t = x;
    t += t;
    r.add_self = raw(t);
    t = x;
    t -= t;
    r.sub_self = raw(t);
    r.eq = x == y;
    r.ne = x != y;
    r.lt = x < y;
    r.cmp = x <=> y;
    r.shl = raw(x << n);
    r.shr = raw(x >> n);
    t = x;
    t <<= n;
    r.shl_assign = raw(t);
    t = x;
    t >>= n;
    r.shr_assign = raw(t);
    r.mul = raw(x * f);
    t = x;
    t *= f;
    r.mul_assign = raw(t);
    r.div = raw(x / d);
    t = x;
    t /= d;
    r.div_assign = raw(t);
    r.mod = x % d;
    r.mul_frac = raw(x.mul_frac(f));
    r.hi = x.hi();
    r.lo = x.lo();
    r.to_u64 = x.hi() == 0 ? x.to_u64() : 0;
    r.be = x.to_be();
    r.from_be = raw(T::from_be(r.be));
    r.be_lt = std::ranges::lexicographical_compare(r.be, y.to_be());
    r.dec = fmt::format("{}", x);
    return r;
}

results expected(u128 a, u128 b, uint64_t f, uint64_t d, unsigned n) {
    results r;
    r.add = r.add_assign = a + b;
    r.sub = r.sub_assign = a - b;
    r.add_self = a + a;
    r.sub_self = 0;
    r.eq = a == b;
    r.ne = a != b;
    r.lt = a < b;
    r.cmp = a <=> b;
    r.shl = r.shl_assign = n >= 128 ? 0 : a << n;
    r.shr = r.shr_assign = n >= 128 ? 0 : a >> n;
    r.mul = r.mul_assign = a * f;
    r.div = r.div_assign = a / d;
    r.mod = static_cast<uint64_t>(a % d);
    r.mul_frac = (a >> 64) * f + (static_cast<u128>(static_cast<uint64_t>(a)) * f >> 64);
    r.hi = static_cast<uint64_t>(a >> 64);
    r.lo = static_cast<uint64_t>(a);
    r.to_u64 = r.hi == 0 ? r.lo : 0;
    for (int i = 0; i < 16; i++)
        r.be[15 - i] = static_cast<std::byte>(a >> (8 * i));
    r.from_be = a;
    r.be_lt = a < b;
    r.dec = fmt::format("{}", a);
    return r;
}

TEST(uint128, randomized_against_native) {
    std::mt19937_64 rng{0x0123'4567'89ab'cdef};

    const uint64_t edges64[] = {
            0,
            1,
            2,
            3,
            10,
            0xffff'ffff,
            uint64_t{1} << 32,
            (uint64_t{1} << 32) + 1,
            BIT63 - 1,
            BIT63,
            BIT63 + 1,
            MAX64 - 1,
            MAX64};
    // Each rng() call is its own statement so that the cases don't depend on the compiler's
    // choice of evaluation order.
    auto r64 = [&]() -> uint64_t {
        const auto kind = rng() % 4;
        if (kind == 0)
            return rng() % 1000;
        if (kind == 1)
            return edges64[rng() % std::size(edges64)];
        const uint64_t v = rng();
        if (kind == 2)
            return v >> (rng() % 64);
        return v;
    };
    auto r128 = [&]() -> u128 {
        const auto kind = rng() % 4;
        if (kind == 0)
            return r64();
        if (kind == 1) {
            const uint64_t hi = r64();
            const uint64_t lo = r64();
            return static_cast<u128>(hi) << 64 | lo;
        }
        const uint64_t hi = rng();
        const uint64_t lo = rng();
        const u128 v = static_cast<u128>(hi) << 64 | lo;
        if (kind == 2)
            return v >> (rng() % 128);
        return v;
    };

    constexpr int CASES = 300'000;
    int failures = 0;
    for (int i = 0; i < CASES && failures < 10; i++) {
        const u128 a = r128();
        const u128 b = rng() % 8 == 0 ? a : r128();
        const uint64_t f = r64();
        uint64_t d = r64();
        while (d == 0)
            d = r64();
        const unsigned n = rng() % 140;

        const auto want = expected(a, b, f, d, n);
        const auto portable = compute<uint128_portable>(a, b, f, d, n);
        auto describe = [&] {
            return fmt::format(
                    "case {}: a={} ({:#x}), b={}, f={}, d={}, n={}", i, a, a, b, f, d, n);
        };
        const auto native = compute<uint128_native>(a, b, f, d, n);
        if (native != want) {
            failures++;
            ADD_FAILURE() << "native != unsigned __int128 arithmetic for " << describe();
        }
        if (portable != native) {
            failures++;
            ADD_FAILURE() << "portable != native for " << describe();
        }
    }
}

#endif

}  // namespace
