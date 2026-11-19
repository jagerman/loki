#include <gtest/gtest.h>

#include "common/guts.h"
#include "rpc/core_rpc_server.h"

using namespace std::literals;
using cryptonote::rpc::l2_rates_json;
using oxen::uint128;

namespace {

const auto sesh =
        tools::make_from_hex_guts<eth::address>("10ea9e5303670331bdddfa66a4cea47dae4fcf3b"sv);
const auto other =
        tools::make_from_hex_guts<eth::address>("0123456789abcdef0123456789abcdef01234567"sv);
const std::vector<eth::address> tokens{sesh, other};

}  // namespace

TEST(rpc_l2_rates, all_zero) {
    auto j = l2_rates_json(std::vector<uint128>{0u, 0u}, tokens);
    EXPECT_TRUE(j.is_object());
    EXPECT_EQ(j.dump(), "{}");
}

TEST(rpc_l2_rates, keyed_by_checksummed_token) {
    auto j = l2_rates_json(std::vector<uint128>{0x7d8b8ff3au, 0u}, tokens);
    EXPECT_EQ(j, (nlohmann::json{{"0x10Ea9E5303670331Bdddfa66A4cEA47dae4fcF3b", "0x7d8b8ff3a"}}));
}

TEST(rpc_l2_rates, every_nonzero_rate) {
    auto j = l2_rates_json(std::vector<uint128>{5u, 0x10u}, tokens);
    EXPECT_EQ(
            j,
            (nlohmann::json{{fmt::format("{}", sesh), "0x5"}, {fmt::format("{}", other), "0x10"}}));
}

TEST(rpc_l2_rates, block_from_before_a_currency) {
    auto j = l2_rates_json(std::vector<uint128>{5u}, tokens);
    EXPECT_EQ(j, (nlohmann::json{{fmt::format("{}", sesh), "0x5"}}));
}

TEST(rpc_l2_rates, rate_without_a_token) {
    auto j = l2_rates_json(std::vector<uint128>{5u, 0u, 7u}, tokens);
    EXPECT_EQ(j, (nlohmann::json{{fmt::format("{}", sesh), "0x5"}}));
}
