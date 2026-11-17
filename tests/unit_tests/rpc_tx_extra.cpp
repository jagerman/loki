#include <gtest/gtest.h>

#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/service_node_list.h"
#include "oxen_economy.h"
#include "rpc/core_rpc_server.h"

namespace {
// A transaction whose tx_extra is an HF19 service node registration reserving `amounts` (atomic
// OXEN) for as many made-up wallets, with a 10% fee
cryptonote::transaction hf19_registration(const std::vector<uint64_t>& amounts) {
    service_nodes::registration_details reg{};
    for (size_t i = 0; i < amounts.size(); i++) {
        cryptonote::account_public_address addr{};
        addr.m_spend_public_key.data()[0] = static_cast<unsigned char>(2 * i + 1);
        addr.m_view_public_key.data()[0] = static_cast<unsigned char>(2 * i + 2);
        reg.reserved.push_back({addr, amounts[i]});
    }
    reg.fee = 1000;  // basis points
    reg.hf = static_cast<uint64_t>(cryptonote::hf::hf19_reward_batching);
    cryptonote::transaction tx{};
    EXPECT_TRUE(cryptonote::add_service_node_registration_to_tx_extra(tx.extra, reg));
    return tx;
}

std::vector<uint32_t> portions(const nlohmann::json& extra) {
    std::vector<uint32_t> result;
    for (const auto& c : extra.at("sn_registration").at("contributors"))
        result.push_back(c.at("portion").get<uint32_t>());
    return result;
}
}  // namespace

TEST(rpc_tx_extra, hf19_registration_portions_are_of_the_networks_requirement) {
    using cryptonote::network_type;
    constexpr uint64_t COIN = oxen::COIN;

    // Mainnet's 15,000 OXEN requirement: a quarter and three quarters
    nlohmann::json extra;
    cryptonote::rpc::load_tx_extra_data(
            extra, hf19_registration({3'750 * COIN, 11'250 * COIN}), network_type::MAINNET, false);
    EXPECT_EQ(portions(extra), (std::vector<uint32_t>{250'000, 750'000}));
    EXPECT_EQ(extra.at("sn_registration").at("fee").get<uint64_t>(), 100'000);

    // Testnet's 100 OXEN requirement
    cryptonote::rpc::load_tx_extra_data(
            extra, hf19_registration({25 * COIN, 75 * COIN}), network_type::TESTNET, false);
    EXPECT_EQ(portions(extra), (std::vector<uint32_t>{250'000, 750'000}));
}
