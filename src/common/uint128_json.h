#pragma once

// Makes oxen::uint128 convertible to nlohmann::json, as its Ethereum quantity string (see
// oxen::to_quantity): JSON numbers can't safely carry values above 2^53, so the RPC writes every
// 128-bit value this way, whatever its size.

#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string>
#include <string_view>

#include "uint128_format.h"

namespace oxen::detail {

inline void to_json(nlohmann::json& j, const uint128& x) {
    j = to_quantity(x);
}

inline void from_json(const nlohmann::json& j, uint128& x) {
    auto v = from_quantity(j.get<std::string_view>());
    if (!v)
        throw std::invalid_argument{"Invalid 128-bit quantity: " + j.get<std::string>()};
    x = *v;
}

}  // namespace oxen::detail
