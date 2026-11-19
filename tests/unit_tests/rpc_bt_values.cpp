#include <gtest/gtest.h>

#include "cryptonote_config.h"
#include "rpc/common/json_bt.h"
#include "rpc/core_rpc_server.h"

using cryptonote::rpc::fee_value;
using cryptonote::rpc::vote_value;

namespace {
constexpr int64_t full = cryptonote::L2_VOTE_FULL_SCORE;
// 7.375 votes, such as 7 full votes plus a third and a seventh backup round's (1/4 + 1/8)
constexpr int64_t seven_and_three_eighths = 7 * full + full * 3 / 8;
}  // namespace

TEST(rpc_vote_value, json_gives_whole_votes) {
    EXPECT_EQ(vote_value(5 * full, false), 5.0);
    EXPECT_EQ(vote_value(seven_and_three_eighths, false), 7.375);
    EXPECT_TRUE(vote_value(full / 2, false).is_number_float());
}

// A bt request's vote values must survive the bt encoding of the response, which has no
// fractional numbers: they are the integer weights.
TEST(rpc_vote_value, bt_gives_integer_weights) {
    nlohmann::json response{
            {"confirmations", vote_value(seven_and_three_eighths, true)},
            {"denials", vote_value(full / 2, true)}};
    oxenc::bt_value bt;
    ASSERT_NO_THROW(bt = oxen::json_to_bt(std::move(response)));
    const auto& dict = std::get<oxenc::bt_dict>(bt);
    EXPECT_EQ(std::get<int64_t>(dict.at("confirmations")), seven_and_three_eighths);
    EXPECT_EQ(std::get<int64_t>(dict.at("denials")), full / 2);
}

TEST(rpc_fee_value, json_gives_a_percentage) {
    EXPECT_EQ(fee_value(1234, false), 12.34);
    EXPECT_EQ(fee_value(10'000, false), 100.0);
}

TEST(rpc_fee_value, bt_gives_ten_thousandths) {
    nlohmann::json response{{"fee", fee_value(1234, true)}};
    oxenc::bt_value bt;
    ASSERT_NO_THROW(bt = oxen::json_to_bt(std::move(response)));
    EXPECT_EQ(std::get<uint64_t>(std::get<oxenc::bt_dict>(bt).at("fee")), 1234);
}
