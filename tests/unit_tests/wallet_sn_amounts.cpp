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

}  // namespace
