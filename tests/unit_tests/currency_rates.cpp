#include "cryptonote_core/currency_rates.h"

#include <gtest/gtest.h>

#include <random>

#include "../rewards_db_test.h"
#include "blockchain_db/testdb.h"
#include "common/uint128_format.h"
#include "cryptonote_core/blockchain.h"
#include "fakechain_forks.h"
#include "l2_tracker/l2_tracker.h"
#include "oxen_economy.h"
#include "serialization/binary_utils.h"

namespace {

using oxen::uint128;
using rates = std::vector<uint128>;

constexpr auto HF23 = cryptonote::feature::CURRENCY_RATES;

// An HF23 block header carries every currency's rate, a 0 rate in a single byte, and no reward or
// l2_reward.
TEST(currency_rates, header) {
    cryptonote::block b{};
    b.major_version = HF23;
    b.reward = 123;
    b.l2_reward = 456;
    b.l2_rates = {uint128{}, uint128{28u} * 1'000'000'000'000'000'000u};
    b.l2_rate_votes = {true, false};
    const auto blob = serialization::dump_binary(static_cast<cryptonote::block_header&>(b));
    cryptonote::block_header h;
    serialization::parse_binary(blob, h);
    EXPECT_EQ(h.l2_rates, b.l2_rates);
    EXPECT_EQ(h.l2_rate_votes, b.l2_rate_votes);
    EXPECT_EQ(h.reward, 0);
    EXPECT_EQ(h.l2_reward, 0);

    // One more 0 rate costs one more byte
    auto longer = b;
    longer.l2_rates.push_back(uint128{});
    EXPECT_EQ(
            serialization::dump_binary(static_cast<cryptonote::block_header&>(longer)).size(),
            blob.size() + 1);

    // An HF22 header has its reward and l2_reward, and no rates
    auto hf22 = b;
    hf22.major_version = cryptonote::hf::hf22_eth_fixup;
    cryptonote::block_header h22;
    serialization::parse_binary(
            serialization::dump_binary(static_cast<cryptonote::block_header&>(hf22)), h22);
    EXPECT_EQ(h22.reward, 123);
    EXPECT_EQ(h22.l2_reward, 456);
    EXPECT_TRUE(h22.l2_rates.empty());
    EXPECT_TRUE(h22.l2_rate_votes.empty());
}

// A block's rate for each currency must be within its step of the previous rate.
TEST(currency_rates, check_rates) {
    using cryptonote::check_rates;
    const uint128 r{1'000'000'000'000u};
    auto ok = [](rates prev, rates next) { EXPECT_NO_THROW(check_rates(prev, next)); };
    auto bad = [](rates prev, rates next) {
        EXPECT_THROW(check_rates(prev, next), std::runtime_error);
    };

    ok({r, r}, {r, r});
    ok({r, r}, {r + r / 50000, r - r / 25000});
    bad({r, r}, {r + r / 50000 + 1, r});
    bad({r, r}, {r, r - r / 25000 - 1});
    // One rate per currency, no more and no fewer
    bad({r, r}, {r});
    bad({r, r}, {r, r, r});
    ok({}, {});
    // 0 stays 0; a nonzero rate never steps to 0
    ok({uint128{}}, {uint128{}});
    bad({uint128{}}, {uint128{1u}});
    bad({r}, {uint128{}});
    bad({uint128{1u}}, {uint128{}});
    // Below the divisors a rate can't step at all that way
    ok({uint128{24'999u}}, {uint128{24'999u}});
    bad({uint128{24'999u}}, {uint128{24'998u}});
    ok({uint128{49'999u}}, {uint128{49'998u}});
    bad({uint128{49'999u}}, {uint128{50'000u}});
    ok({uint128{50'000u}}, {uint128{50'001u}});
    ok({uint128{25'000u}}, {uint128{24'999u}});
    // At the top the upper bound stops at the largest rate rather than wrapping around
    const uint128 max{~uint64_t{0}, ~uint64_t{0}};
    EXPECT_EQ(cryptonote::rate_step_range(max), (std::pair{max - max / 25000, max}));
    ok({max}, {max});
    ok({max}, {max - max / 25000});
    bad({max}, {max - max / 25000 - 1});
    ok({max - 1}, {max});
}

// A database of blocks given by height, for the rate lookups.
struct headers_db : cryptonote::BaseTestDB {
    std::vector<cryptonote::block> blocks;

    // Adds a block at the next height: HF22 if `l2_rates` is empty, else HF23 with those rates.
    void add(rates l2_rates = {}) {
        auto& b = blocks.emplace_back();
        b.major_version = l2_rates.empty() ? cryptonote::hf::hf22_eth_fixup : HF23;
        b.l2_rates = std::move(l2_rates);
    }

    cryptonote::block get_block_from_height(uint64_t height, size_t*) const override {
        return blocks.at(height);
    }
    uint64_t height() const override { return blocks.size(); }
};

// A block's rates as a given number of currencies: 0 for any it doesn't list, and all 0 before
// HF23.
TEST(currency_rates, block_rates) {
    headers_db db;
    db.add();
    db.add({uint128{5u}, uint128{7u}});
    EXPECT_EQ(cryptonote::block_rates(db, 0, 3), (rates{0u, 0u, 0u}));
    EXPECT_EQ(cryptonote::block_rates(db, 1, 3), (rates{5u, 7u, 0u}));
    EXPECT_EQ(cryptonote::block_rates(db, 1, 2), (rates{5u, 7u}));
}

// A block's pool reward for each currency is the lowest of its rates in the 15 blocks before it,
// counting blocks before HF23 and before the currency existed as 0.
TEST(currency_rates, pool_rewards) {
    using cryptonote::pool_rewards;
    headers_db db;
    for (int i = 0; i < 10; i++)
        db.add();
    for (int i = 0; i < 20; i++)
        db.add({uint128{1000u + i}, uint128{2000u}});
    // The first HF23 block is at 10: up to block 24 the window still has an HF22 block
    EXPECT_EQ(pool_rewards(db, 11, 2), (rates{0u, 0u}));
    EXPECT_EQ(pool_rewards(db, 24, 2), (rates{0u, 0u}));
    EXPECT_EQ(pool_rewards(db, 25, 2), (rates{1000u, 2000u}));
    EXPECT_EQ(pool_rewards(db, 26, 2), (rates{1001u, 2000u}));
    EXPECT_EQ(pool_rewards(db, 30, 2), (rates{1005u, 2000u}));
    // A third currency, listed from block 30 on
    db.add({uint128{900u}, uint128{2000u}, uint128{50u}});
    EXPECT_EQ(pool_rewards(db, 31, 3), (rates{900u, 2000u, 0u}));
    // Every rate counts: a single low one is the reward for the 15 blocks after it
    for (int i = 0; i < 14; i++)
        db.add({uint128{1100u}, uint128{2000u}, uint128{50u}});
    EXPECT_EQ(pool_rewards(db, 45, 3), (rates{900u, 2000u, 50u}));
    db.add({uint128{1100u}, uint128{2000u}, uint128{50u}});
    EXPECT_EQ(pool_rewards(db, 46, 3), (rates{1100u, 2000u, 50u}));
}

eth::address token(uint8_t i) {
    eth::address a{};
    a.data_[0] = 0xee;
    a.data_[19] = i;
    return a;
}

// A block's reward in each currency: what its pool emits and pays, FOLD's fixed emission, and what
// its split credited and carried, both or neither as the rewards database holds them.
TEST(currency_rates, block_rewards) {
    using cryptonote::FOLD_CURRENCY;
    using cryptonote::SESH_CURRENCY;
    constexpr auto net = cryptonote::network_type::FAKECHAIN;
    test::fakechain_forks forks{test::hf23_at(1)};
    headers_db db;
    db.blocks.emplace_back().major_version = cryptonote::hf::hf20_eth_transition;
    test::RewardsDBTest rewards{net, ":memory:"};
    for (uint64_t h = 1; h <= 20; h++) {
        db.add({uint128{1000u + h}, uint128{}});
        rewards.set_pending_credited(SESH_CURRENCY, 10u * h);
        rewards.set_pending_credited(FOLD_CURRENCY, 20u * h);
        rewards.set_pending_carry(SESH_CURRENCY, h);
        rewards.publish_block();
    }
    const auto tokens = rewards.currency_tokens();

    auto r = cryptonote::block_rewards(db, rewards, net, 20);
    ASSERT_EQ(r.size(), 2u);
    EXPECT_EQ(r[SESH_CURRENCY].token, tokens[SESH_CURRENCY]);
    EXPECT_EQ(r[SESH_CURRENCY].pool_emission, uint128{1020u});
    // The lowest rate of blocks 5 to 19
    EXPECT_EQ(r[SESH_CURRENCY].pool_reward, uint128{1005u});
    EXPECT_EQ(r[SESH_CURRENCY].fixed_reward, uint128{});
    ASSERT_TRUE(r[SESH_CURRENCY].split);
    EXPECT_EQ(r[SESH_CURRENCY].split->credited, uint128{200u});
    EXPECT_EQ(r[SESH_CURRENCY].split->carried, uint128{20u});
    EXPECT_EQ(r[FOLD_CURRENCY].token, tokens[FOLD_CURRENCY]);
    EXPECT_EQ(r[FOLD_CURRENCY].pool_emission, uint128{});
    EXPECT_EQ(r[FOLD_CURRENCY].pool_reward, uint128{});
    EXPECT_EQ(r[FOLD_CURRENCY].fixed_reward, oxen::fold_base_emission(19));
    ASSERT_TRUE(r[FOLD_CURRENCY].split);
    EXPECT_EQ(r[FOLD_CURRENCY].split->credited, uint128{400u});
    EXPECT_EQ(r[FOLD_CURRENCY].split->carried, uint128{});

    // Below the heights the rewards hold in memory (13 to 20), with no full history: no record
    auto old = cryptonote::block_rewards(db, rewards, net, 12);
    ASSERT_EQ(old.size(), 2u);
    EXPECT_FALSE(old[SESH_CURRENCY].split);
    EXPECT_FALSE(old[FOLD_CURRENCY].split);
    // (Its pool reward counts block 0, from before HF23, as a rate of 0)
    EXPECT_EQ(old[SESH_CURRENCY].pool_reward, uint128{});
    EXPECT_EQ(old[SESH_CURRENCY].pool_emission, uint128{1012u});

    EXPECT_THROW(cryptonote::block_rewards(db, rewards, net, 21), std::out_of_range);
    EXPECT_THROW(cryptonote::block_rewards(db, rewards, net, 0), std::invalid_argument);
}

// A block's expected rates for a reading: each currency's reading (0 if absent) clamped into the
// step range of its previous rate.
TEST(currency_rates, expected_rates) {
    const uint128 r{1'000'000'000'000u};
    cryptonote::rate_context ctx{{token(0), token(1), token(2)}, {r, r, uint128{}}};
    using reading = std::vector<eth::currency_rate>;

    // Unchanged, and within the step either way
    EXPECT_EQ(ctx.expected_rates(reading{{token(0), r}, {token(1), r}}), (rates{r, r, 0u}));
    EXPECT_EQ(
            ctx.expected_rates(reading{{token(0), r + 5}, {token(1), r - 7}}),
            (rates{r + 5, r - 7, 0u}));
    // Beyond the step: clamped to it; from 0 nothing moves
    EXPECT_EQ(
            ctx.expected_rates(reading{{token(0), r * 2}, {token(1), uint128{1u}}, {token(2), r}}),
            (rates{r + r / 50000, r - r / 25000, 0u}));
    // A currency the reading doesn't list reads as 0; a token only in the reading is ignored; of a
    // token listed twice the first counts
    EXPECT_EQ(
            ctx.expected_rates(reading{{token(5), 5u}, {token(1), r + 1}, {token(1), r + 2}}),
            (rates{r - r / 25000, r + 1, 0u}));
    // A rate below 25,000 can't step down, so a currency the reading drops keeps its rate
    cryptonote::rate_context small{{token(0)}, {uint128{100u}}};
    EXPECT_EQ(small.expected_rates(reading{}), (rates{100u}));
    // At the largest rate the range still holds it
    const uint128 max{~uint64_t{0}, ~uint64_t{0}};
    cryptonote::rate_context top{{token(0)}, {max}};
    EXPECT_EQ(top.expected_rates(reading{{token(0), max}}), (rates{max}));
    EXPECT_EQ(top.expected_rates(reading{}), (rates{max - max / 25000}));

    // Whatever the reading, the expected rates are valid ones
    std::mt19937_64 rng{42};
    for (int i = 0; i < 1000; i++) {
        cryptonote::rate_context rc{{token(0), token(1), token(2)}, {}};
        for (int c = 0; c < 3; c++)
            rc.prev.push_back(uint128{rng(), rng()} >> (rng() % 128));
        reading rd;
        for (uint8_t c = 0; c < 3; c++)
            if (rng() % 4)
                rd.push_back({token(c), uint128{rng(), rng()} >> (rng() % 128)});
        EXPECT_NO_THROW(cryptonote::check_rates(rc.prev, rc.expected_rates(rd)));
    }
}

}  // namespace
