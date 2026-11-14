#pragma once

#include <cassert>
#include <nlohmann/json.hpp>

namespace cryptonote::rpc {

// Rewrites a get_accrued_rewards response into the form that Oxen 10.x wallets expect from the
// get_accrued_batched_earnings name they call it by (their serialization didn't support dicts):
// `"addresses": [...], "amounts": [...]` in place of `balances`.  Only an OXEN address's entry,
// which has an `amount`, goes in: an ETH address's values are per currency.
inline void to_oxen10_batched_earnings(nlohmann::json& response) {
    auto addrs = nlohmann::json::array();
    auto amts = nlohmann::json::array();
    for (const auto& entry : response["balances"]) {
        auto address = entry.find("address");
        auto amount = entry.find("amount");
        if (address == entry.end() || amount == entry.end())
            continue;
        assert(address->is_string());
        assert(amount->is_number_unsigned());
        addrs.push_back(*address);
        amts.push_back(*amount);
    }
    response.erase("balances");
    response["addresses"] = std::move(addrs);
    response["amounts"] = std::move(amts);
}

}  // namespace cryptonote::rpc
