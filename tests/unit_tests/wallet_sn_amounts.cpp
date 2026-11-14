// The wallet's reading of service node amounts from get_service_nodes, which the daemon writes as
// "0x" hex quantities from HF23's release (and as numbers before it).

#include <gtest/gtest.h>

#include <nlohmann/json.hpp>

#include "wallet/wallet2.h"

namespace {

using nlohmann::json;
using tools::sn_rpc_amount;

TEST(wallet_sn_amounts, reads_quantities_and_numbers) {
    EXPECT_EQ(sn_rpc_amount(json("0x0")), 0u);
    EXPECT_EQ(sn_rpc_amount(json("0x16bcc41e9000")), 25'000'000'000'000u);
    EXPECT_EQ(sn_rpc_amount(json("0xffffffffffffffff")), ~uint64_t{0});
    EXPECT_EQ(sn_rpc_amount(json(uint64_t{25'000'000'000'000})), 25'000'000'000'000u);
}

TEST(wallet_sn_amounts, refuses_what_it_cant_hold) {
    EXPECT_THROW(sn_rpc_amount(json("0x10000000000000000")), std::runtime_error);
    EXPECT_THROW(sn_rpc_amount(json("0x54b40b1f852bda00000")), std::runtime_error);
    EXPECT_THROW(sn_rpc_amount(json("12345")), std::runtime_error);
    EXPECT_THROW(sn_rpc_amount(json("0x")), std::runtime_error);
    EXPECT_THROW(sn_rpc_amount(json(-5)), std::runtime_error);
    EXPECT_THROW(sn_rpc_amount(json(nullptr)), std::runtime_error);
}

// A contributor staked through the contract (an Ethereum address) has no locked contributions
// listed; an OXEN-address one has them, and a reserved spot counts until it is contributed in full.
TEST(wallet_sn_amounts, existing_contributions) {
    const json eth_contributor{
            {"address", "0x87A8B87480388d30d907f26Bfa381eC2fa26b9dD"},
            {"amount", "0x16bcc41e9000"},
            {"beneficiary", "0x87A8B87480388d30d907f26Bfa381eC2fa26b9dD"}};
    EXPECT_EQ(tools::sn_locked_contributions(eth_contributor), json::array());
    EXPECT_EQ(tools::sn_existing_contributions(json::array({eth_contributor})), 0u);

    const json locked = json::array(
            {json{{"amount", uint64_t{100}}, {"key_image", "aa"}},
             json{{"amount", uint64_t{200}}, {"key_image", "bb"}}});
    const json oxen_contributor{
            {"address", "LOxenAddress"}, {"amount", "0x12c"}, {"locked_contributions", locked}};
    const json reserving{
            {"address", "LOxenAddress2"},
            {"amount", "0x0"},
            {"reserved", "0x64"},
            {"locked_contributions", json::array()}};
    EXPECT_EQ(tools::sn_locked_contributions(oxen_contributor), locked);
    EXPECT_EQ(
            tools::sn_existing_contributions(
                    json::array({oxen_contributor, reserving, eth_contributor})),
            3u);
}

}  // namespace
