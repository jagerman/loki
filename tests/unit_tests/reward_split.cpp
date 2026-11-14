#include <gtest/gtest.h>

#include <algorithm>
#include <map>
#include <optional>
#include <random>

#include "blockchain_db/sqlite/reward_weights.h"
#include "blockchain_db/sqlite/rewards_db.h"
#include "common/uint128_format.h"
#include "cryptonote_basic/hardfork.h"
#include "fakechain_forks.h"
#include "oxen_economy.h"

namespace {

using cryptonote::currency_index;
using cryptonote::FOLD_CURRENCY;
using cryptonote::REWARD_WEIGHT_WHOLE;
using cryptonote::reward_weights;
using cryptonote::rewards_address;
using cryptonote::SESH_CURRENCY;
using oxen::uint128;

constexpr auto HF23 = cryptonote::hf::hf23_larger_pulse;

using test::fakechain_forks;
using test::hf23_at;

struct split_db : cryptonote::RewardsDB {
    using RewardsDB::pending_carry;
    using RewardsDB::RewardsDB;
};

rewards_address wallet(uint8_t i) {
    eth::address a{};
    a.data_[0] = 2;
    a.data_[19] = i;
    return a;
}

using balances = std::map<std::pair<std::string, currency_index>, uint128>;

struct state {
    balances rows;
    std::map<currency_index, uint128> carries;
    bool operator==(const state&) const = default;
};

// Adds HF23 blocks to a RewardsDB as the blockchain would, with the given SESH payout (and no FOLD
// payout) and weights.
struct harness {
    session::sqlite::Database sql{":memory:"};
    std::optional<split_db> db;
    service_nodes::service_node_list::state_t sn_state{nullptr};

    explicit harness(uint64_t start_height) {
        db.emplace(cryptonote::network_type::FAKECHAIN, sql);
        db->reset_database(start_height);
    }

    bool add(
            uint64_t reward,
            std::shared_ptr<const reward_weights> weights,
            std::vector<cryptonote::passed_vote> passed = {}) {
        cryptonote::block b{};
        b.major_version = HF23;
        b._height = db->height + 1;
        service_nodes::block_add_result block_add{};
        block_add.payouts = {reward, uint128{}};
        block_add.reward_weights = std::move(weights);
        block_add.passed_votes = std::move(passed);
        return db->add_block(b, sn_state, block_add);
    }

    int64_t stored_currencies() {
        return sql.conn().prepared_get<int64_t>("SELECT COUNT(*) FROM currencies");
    }

    state current() const {
        state s;
        for (const auto& [key, row] : db->get_accrued_rows().lifetime)
            if (row.lifetime_rewards > 0)
                s.rows[{"{}"_format(std::get<eth::address>(key.address)), key.currency}] =
                        row.lifetime_rewards;
        for (currency_index c : {SESH_CURRENCY, FOLD_CURRENCY})
            if (auto carry = db->pending_carry(c); carry > 0)
                s.carries[c] = carry;
        return s;
    }

    uint128 credited(currency_index c) const {
        uint128 total;
        for (const auto& [key, row] : db->get_accrued_rows().lifetime)
            if (key.currency == c)
                total += row.lifetime_rewards;
        return total;
    }
};

std::shared_ptr<const reward_weights> weights(reward_weights w) {
    return std::make_shared<const reward_weights>(std::move(w));
}

uint128 emission(uint64_t height, uint64_t hf23_height) {
    return oxen::fold_base_emission(height - hf23_height);
}

TEST(reward_split, one_wallet_gets_everything) {
    fakechain_forks forks{hf23_at(100)};
    harness h{99};
    const auto all = weights({{wallet(1), REWARD_WEIGHT_WHOLE}});
    uint128 fold;
    for (int i = 0; i < 10; i++) {
        ASSERT_TRUE(h.add(16'000'000'000, all));
        fold += emission(h.db->height, 100);
    }
    EXPECT_EQ(
            h.current(),
            (state{.rows = {
                           {{"{}"_format(std::get<eth::address>(wallet(1))), SESH_CURRENCY},
                            uint128{160'000'000'000u}},
                           {{"{}"_format(std::get<eth::address>(wallet(1))), FOLD_CURRENCY},
                            fold}}}));
}

TEST(reward_split, below_the_minimum_is_carried) {
    fakechain_forks forks{hf23_at(100)};
    harness h{99};
    const auto halves =
            weights({{wallet(1), REWARD_WEIGHT_WHOLE >> 1}, {wallet(2), REWARD_WEIGHT_WHOLE >> 1}});
    ASSERT_TRUE(h.add(400'000, halves));
    EXPECT_EQ(h.db->pending_carry(SESH_CURRENCY), uint128{400'000u});
    EXPECT_EQ(h.credited(SESH_CURRENCY), uint128{});
    ASSERT_TRUE(h.add(400'000, halves));
    EXPECT_EQ(h.db->pending_carry(SESH_CURRENCY), uint128{800'000u});
    // 1,200,000 reaches the minimum: all of it is paid, half each
    ASSERT_TRUE(h.add(400'000, halves));
    EXPECT_EQ(h.db->pending_carry(SESH_CURRENCY), uint128{});
    EXPECT_EQ(h.credited(SESH_CURRENCY), uint128{1'200'000u});
    // An odd amount leaves its rounding in the carry
    ASSERT_TRUE(h.add(1'000'001, halves));
    EXPECT_EQ(h.db->pending_carry(SESH_CURRENCY), uint128{1u});
    EXPECT_EQ(h.credited(SESH_CURRENCY), uint128{2'200'000u});
}

TEST(reward_split, no_payable_nodes_carries_everything) {
    fakechain_forks forks{hf23_at(100)};
    harness h{99};
    uint128 fold;
    for (int i = 0; i < 5; i++) {
        ASSERT_TRUE(h.add(7'000'000'000, weights({})));
        fold += emission(h.db->height, 100);
    }
    EXPECT_EQ(h.db->pending_carry(SESH_CURRENCY), uint128{35'000'000'000u});
    EXPECT_EQ(h.db->pending_carry(FOLD_CURRENCY), fold);
    EXPECT_TRUE(h.current().rows.empty());

    ASSERT_TRUE(h.add(7'000'000'000, weights({{wallet(3), REWARD_WEIGHT_WHOLE}})));
    fold += emission(h.db->height, 100);
    EXPECT_EQ(h.db->pending_carry(SESH_CURRENCY), uint128{});
    EXPECT_EQ(h.db->pending_carry(FOLD_CURRENCY), uint128{});
    EXPECT_EQ(h.credited(SESH_CURRENCY), uint128{42'000'000'000u});
    EXPECT_EQ(h.credited(FOLD_CURRENCY), fold);
}

TEST(reward_split, base_emission_ends) {
    const uint64_t F = oxen::FOLD_EMISSION_FLAT_BLOCKS, T = oxen::FOLD_EMISSION_TAPER_BLOCKS;
    fakechain_forks forks{hf23_at(1000)};
    // Starting a few blocks before the end of the taper
    harness h{1000 + F + T - 6};
    const auto all = weights({{wallet(1), REWARD_WEIGHT_WHOLE}});
    uint128 fold;
    for (int i = 0; i < 10; i++) {
        ASSERT_TRUE(h.add(0, all));
        fold += emission(h.db->height, 1000);
    }
    EXPECT_GT(fold, uint128{});
    EXPECT_EQ(h.credited(FOLD_CURRENCY), fold);
    EXPECT_EQ(h.db->pending_carry(FOLD_CURRENCY), uint128{});
    EXPECT_EQ(emission(h.db->height, 1000), uint128{});
}

TEST(reward_split, invalid_weights_fail_the_block) {
    fakechain_forks forks{hf23_at(100)};
    harness h{99};
    ASSERT_TRUE(h.add(5'000'000'000, weights({{wallet(1), REWARD_WEIGHT_WHOLE}})));
    const auto before = h.current();
#ifdef NDEBUG  // (A debug build asserts on it, as a bug)
    // More than the whole in total (which the weights can never be): the block fails and changes
    // nothing, rather than the carry wrapping around.
    EXPECT_FALSE(h.add(
            5'000'000'000,
            weights({{wallet(1), REWARD_WEIGHT_WHOLE}, {wallet(2), REWARD_WEIGHT_WHOLE >> 1}})));
#endif
    EXPECT_FALSE(h.add(5'000'000'000, weights({{wallet(1), REWARD_WEIGHT_WHOLE + 1}})));
    EXPECT_FALSE(h.add(5'000'000'000, nullptr));
    EXPECT_EQ(h.db->height, 100);
    EXPECT_EQ(h.current(), before);
}

// A long run of blocks with random rewards (including none, and ones below the minimum), weights
// (including no nodes, and one wallet with all of it) and rewinds, checking every block that:
// - nothing is created or lost: each currency's credits plus its new carry are its payout plus its
//   base emission plus its previous carry;
// - no wallet's lifetime_rewards ever decreases;
// - rewinding within the in-memory heights, or reloading from a stored snapshot, gives back the
//   values that the height had, and adding the same blocks again gives the same values.
TEST(reward_split, randomized_conservation_rewind_and_reload) {
    const uint64_t H23 = 1000;
    fakechain_forks forks{hf23_at(H23)};
    harness h{H23 - 1};
    std::mt19937_64 rng{2024};

    struct input {
        uint64_t reward;
        std::shared_ptr<const reward_weights> weights;
    };
    std::map<uint64_t, input> inputs;
    std::map<uint64_t, state> states;
    states[h.db->height] = h.current();

    auto random_weights = [&rng] {
        reward_weights w;
        switch (rng() % 10) {
            case 0: return w;  // No payable nodes
            case 1: w.emplace_back(wallet(rng() % 40), REWARD_WEIGHT_WHOLE); return w;
        }
        // Random cuts of the whole, less a little (as the roundings make it)
        std::vector<uint64_t> cuts;
        const int k = 1 + rng() % 30;
        for (int i = 1; i < k; i++)
            cuts.push_back(rng());
        std::sort(cuts.begin(), cuts.end());
        std::map<uint8_t, uint128> m;
        uint128 prev;
        for (uint64_t cut : cuts) {
            m[rng() % 40] += uint128{cut} - prev;
            prev = cut;
        }
        m[rng() % 40] += REWARD_WEIGHT_WHOLE - prev - rng() % 100;
        for (const auto& [i, share] : m)
            if (share > 0)
                w.emplace_back(wallet(i), share);
        std::sort(w.begin(), w.end(), [](const auto& a, const auto& b) {
            return cryptonote::rewards_address_less{}(a.first, b.first);
        });
        return w;
    };
    auto random_reward = [&rng]() -> uint64_t {
        switch (rng() % 6) {
            case 0: return 0;
            case 1: return rng() % 1'500'000;
            case 2: return rng() >> 1;
            default: return 1'000'000'000 + rng() % 100'000'000'000;
        }
    };

    auto add_block = [&](uint64_t height) {
        const auto& in = inputs.at(height);
        const auto before = h.current();
        const uint128 sesh_before = h.credited(SESH_CURRENCY),
                      fold_before = h.credited(FOLD_CURRENCY);
        const uint128 sesh_carry = h.db->pending_carry(SESH_CURRENCY);
        const uint128 fold_carry = h.db->pending_carry(FOLD_CURRENCY);
        ASSERT_TRUE(h.add(in.reward, in.weights)) << height;
        ASSERT_EQ(h.db->height, height);
        ASSERT_EQ(
                h.credited(SESH_CURRENCY) - sesh_before + h.db->pending_carry(SESH_CURRENCY),
                uint128{in.reward} + sesh_carry)
                << height;
        ASSERT_EQ(
                h.credited(FOLD_CURRENCY) - fold_before + h.db->pending_carry(FOLD_CURRENCY),
                emission(height, H23) + fold_carry)
                << height;
        const auto after = h.current();
        for (const auto& [key, value] : before.rows)
            ASSERT_GE(after.rows.at(key), value) << height;
        if (auto it = states.find(height); it != states.end())
            ASSERT_EQ(after, it->second) << "height " << height << " differs on re-adding";
        states[height] = after;
    };

    uint64_t rewinds = 0, reloads = 0;
    std::shared_ptr<const reward_weights> w =
            std::make_shared<const reward_weights>(random_weights());
    for (int step = 0; step < 4000; step++) {
        const uint64_t next = h.db->height + 1;
        if (!inputs.count(next)) {
            if (rng() % 8 == 0)
                w = std::make_shared<const reward_weights>(random_weights());
            inputs[next] = {random_reward(), w};
        }
        add_block(next);
        if (::testing::Test::HasFatalFailure())
            return;

        if (rng() % 50 == 0) {
            // (Right after a reload or a rewind fewer heights are held, so not all of these can
            // be.)
            const uint64_t back = h.db->height - 1 - rng() % 5;
            if (!h.db->can_restore(back))
                continue;
            h.db->blockchain_detached(back);
            ASSERT_EQ(h.current(), states.at(back)) << "rewound to " << back;
            rewinds++;
        } else if (step > 200 && rng() % 200 == 0) {
            h.db.emplace(cryptonote::network_type::FAKECHAIN, h.sql);
            ASSERT_EQ(h.current(), states.at(h.db->height)) << "reloaded at " << h.db->height;
            reloads++;
        }
    }
    EXPECT_GT(rewinds, 20);
    EXPECT_GT(reloads, 5);
}

// A passing vote for a token that isn't a currency creates it, at the next index, with the block it
// passes in (once, however many votes for it pass there), and it goes again with a rewind or a
// reload to before that block; a passing vote for a currency creates nothing.
TEST(reward_split, created_currencies) {
    fakechain_forks forks{hf23_at(100)};
    harness h{99};
    const auto all = weights({{wallet(1), REWARD_WEIGHT_WHOLE}});
    ASSERT_TRUE(h.add(16'000'000'000, all));
    const auto initial = h.db->currency_tokens();
    ASSERT_EQ(initial.size(), 2);
    eth::address token{};
    token.data_[0] = 7;

    ASSERT_TRUE(h.add(16'000'000'000, all, {{initial[1], 5u}}));
    EXPECT_EQ(h.db->currency_count(), 2);
    ASSERT_TRUE(h.add(16'000'000'000, all, {{token, 5u}, {initial[1], 6u}, {token, 7u}}));
    auto with = initial;
    with.push_back(token);
    EXPECT_EQ(h.db->currency_tokens(), with);
    EXPECT_EQ(h.db->currency_count(), 3);
    EXPECT_EQ(h.stored_currencies(), 3);
    const auto created = h.db->height;
    for (int i = 0; i < 5; i++)
        ASSERT_TRUE(h.add(16'000'000'000, all));

    // A rewind to the block before it
    h.db->blockchain_detached(created - 1);
    EXPECT_EQ(h.db->currency_tokens(), initial);
    EXPECT_EQ(h.db->currency_count(), 2);
    EXPECT_EQ(h.stored_currencies(), 2);

    // Added again, and then a reload to before it
    ASSERT_TRUE(h.add(16'000'000'000, all, {{token, 5u}}));
    EXPECT_EQ(h.db->currency_tokens(), with);
    h.db.reset();
    h.db.emplace(cryptonote::network_type::FAKECHAIN, h.sql);
    ASSERT_LT(h.db->height, created);
    EXPECT_EQ(h.db->currency_tokens(), initial);
    EXPECT_EQ(h.stored_currencies(), 2);
}

}  // namespace
