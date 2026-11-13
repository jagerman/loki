#pragma once

// Makes oxen::uint128 formattable with fmt, as its decimal value; also the portable implementation
// by name (oxen::detail::uint128_portable, for the tests) wherever its header is included too.
// Kept out of common/uint128.h so that using the type doesn't pull in fmt.

#include <fmt/format.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

#include "uint128.h"

namespace oxen::detail {

// Only defined (by common/uint128_portable.h) where needed, but the formatter below can be
// declared for it regardless: nothing is instantiated until a value is actually formatted.
class uint128_portable;

template <typename T>
std::string to_decimal(T x) {
    // Peels off 19 decimal digits (the most that fit in a uint64_t) at a time; 2^128 - 1
    // has 39.
    constexpr uint64_t chunk = 10'000'000'000'000'000'000ULL;
    std::array<uint64_t, 3> parts;
    size_t n = 0;
    do {
        parts[n++] = x % chunk;
        x = x / chunk;
    } while (x != T{});
    std::string s = fmt::format("{}", parts[--n]);
    while (n > 0)
        fmt::format_to(std::back_inserter(s), "{:019d}", parts[--n]);
    return s;
}

template <typename T>
struct uint128_formatter : fmt::formatter<std::string_view> {
    auto format(const T& x, fmt::format_context& ctx) const {
        return fmt::formatter<std::string_view>::format(to_decimal(x), ctx);
    }
};

}  // namespace oxen::detail

namespace fmt {

template <>
struct formatter<oxen::detail::uint128_portable>
        : oxen::detail::uint128_formatter<oxen::detail::uint128_portable> {};

#ifdef __SIZEOF_INT128__
template <>
struct formatter<oxen::detail::uint128_native>
        : oxen::detail::uint128_formatter<oxen::detail::uint128_native> {};
#endif

}  // namespace fmt

namespace oxen {

/// `x` as an Ethereum JSON-RPC "quantity": 0x followed by its hex digits, without leading zeros
/// ("0x0" for 0).  This is how a uint128 appears in JSON.
inline std::string to_quantity(const uint128& x) {
    if (x.hi())
        return fmt::format("0x{:x}{:016x}", x.hi(), x.lo());
    return fmt::format("0x{:x}", x.lo());
}

}  // namespace oxen
