#include "rpc/accrued_rewards_compat.h"

#include <gtest/gtest.h>

#include <cstdint>

namespace {

using nlohmann::json;

TEST(accrued_rewards_compat, no_entries) {
    json response{{"balances", json::array()}, {"status", "OK"}};
    cryptonote::rpc::to_oxen10_batched_earnings(response);
    EXPECT_EQ(
            response,
            (json{{"addresses", json::array()}, {"amounts", json::array()}, {"status", "OK"}}));
}

TEST(accrued_rewards_compat, oxen_entries_only) {
    json response{
            {"balances",
             json::array(
                     {{{"address", "0x000003a385D21dAcd8114D9b86EC9a25111c3F03"},
                       {"found", true},
                       {"amounts",
                        {{"0x10Ea9E5303670331Bdddfa66A4cEA47dae4fcF3b", {{"claimable", "0x5"}}}}}},
                      {{"address", "LoxenA"}, {"found", true}, {"amount", uint64_t{123}}},
                      {{"address", "0x1111111111111111111111111111111111111111"},
                       {"found", false},
                       {"amounts", json::object()}},
                      {{"address", "LoxenB"}, {"found", false}, {"amount", uint64_t{0}}}})},
            {"status", "OK"}};
    cryptonote::rpc::to_oxen10_batched_earnings(response);
    EXPECT_EQ(
            response,
            (json{{"addresses", json::array({"LoxenA", "LoxenB"})},
                  {"amounts", json::array({uint64_t{123}, uint64_t{0}})},
                  {"status", "OK"}}));
}

TEST(accrued_rewards_compat, eth_entries_only) {
    json response{
            {"balances",
             json::array(
                     {{{"address", "0x1111111111111111111111111111111111111111"},
                       {"found", false},
                       {"amounts", json::object()}}})},
            {"status", "OK"}};
    cryptonote::rpc::to_oxen10_batched_earnings(response);
    EXPECT_EQ(
            response,
            (json{{"addresses", json::array()}, {"amounts", json::array()}, {"status", "OK"}}));
}

}  // namespace
