#include "currency_rates.h"

#include <stdexcept>

#include "common/format.h"
#include "common/uint128_format.h"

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

}  // namespace cryptonote
