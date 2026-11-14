#include "currency_rates.h"

#include <algorithm>
#include <stdexcept>

#include "common/format.h"
#include "common/uint128_format.h"
#include "l2_tracker/l2_tracker.h"

namespace cryptonote {

void check_rates(std::span<const oxen::uint128> prev, std::span<const oxen::uint128> rates) {
    if (rates.size() != prev.size())
        throw std::runtime_error{
                "Invalid l2_rates: {} rates for {} currencies"_format(rates.size(), prev.size())};
    for (size_t c = 0; c < rates.size(); c++)
        if (auto [lo, hi] = rate_step_range(prev[c]); rates[c] < lo || rates[c] > hi)
            throw std::runtime_error{
                    "Invalid l2_rates: currency {}'s rate {} is outside [{}, {}] of its previous "
                    "rate {}"_format(c, rates[c], lo, hi, prev[c])};
}

std::vector<oxen::uint128> rate_context::expected_rates(
        std::span<const eth::currency_rate> reading) const {
    std::vector<oxen::uint128> rates;
    rates.reserve(tokens.size());
    for (size_t c = 0; c < tokens.size(); c++) {
        auto it = std::find_if(reading.begin(), reading.end(), [&](const auto& r) {
            return r.token == tokens[c];
        });
        const auto [lo, hi] = rate_step_range(prev[c]);
        rates.push_back(std::clamp(it == reading.end() ? oxen::uint128{} : it->per_block, lo, hi));
    }
    return rates;
}

}  // namespace cryptonote
