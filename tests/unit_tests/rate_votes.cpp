#include <gtest/gtest.h>

#include "common/uint128_format.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/currency_rates.h"
#include "sn_state_driver.h"

namespace {

using oxen::uint128;
using test::sn_state_driver;
using rates = std::vector<uint128>;

constexpr uint64_t HF23_HEIGHT = 60;
constexpr uint32_t FULL = cryptonote::L2_VOTE_FULL_SCORE;
constexpr size_t FOLD = 1;
constexpr size_t WINDOW = cryptonote::L2_REWARD_CONSENSUS_BLOCKS;

// A pool rate vote transaction proposing that `token`'s rate become `rate`.
cryptonote::transaction proposal(const eth::address& token, const uint128& rate) {
    eth::event::PoolRateVote vote{0, 1'000};
    vote.token = token;
    vote.rate = rate;
    cryptonote::transaction tx;
    tx.version = cryptonote::transaction::get_max_version_for_hf(cryptonote::hf::hf23_larger_pulse);
    tx.type = cryptonote::txtype::ethereum_pool_rate_vote;
    cryptonote::add_l2_event_to_tx_extra(tx.extra, vote);
    return tx;
}

eth::address token(uint8_t i) {
    eth::address a{};
    a.data_[0] = 0xee;
    a.data_[19] = i;
    return a;
}

// Makes `b` a pulse block of round `round` (to the vote tally, which only reads those).
void pulse_round(cryptonote::block& b, uint8_t round) {
    b.pulse.round = round;
    b.pulse.validator_bitset = 1;
}

struct vote_driver : sn_state_driver {
    vote_driver() : sn_state_driver{HF23_HEIGHT, 30} { add_until(HF23_HEIGHT); }

    const cryptonote::rate_votes& votes() const { return state.rate_votes; }

    const eth::address& fold() const { return tokens[FOLD]; }

    // The previous rates of the next block.
    rates prev() const { return previous_rates(state.height + 1, state); }

    // The next block, voting `yes` (or not) on every pending vote and including `txs`.
    cryptonote::block block(bool yes, const std::vector<cryptonote::transaction>& txs = {}) const {
        auto b = next_block();
        b.l2_rate_votes.assign(cryptonote::pending_count(votes()), yes);
        for (const auto& tx : txs)
            b.tx_hashes.push_back(cryptonote::get_transaction_hash(tx));
        b.tx_eth_count = txs.size();
        return b;
    }

    // Adds a block including `tx` (and voting yes on everything pending), returning `tx`'s id.
    crypto::hash propose(const cryptonote::transaction& tx) {
        add(block(true, {tx}), {tx});
        return cryptonote::get_transaction_hash(tx);
    }

    // Proposes `rate` for `t` and votes yes until it passes, returning the result of the block it
    // passes in (the including block's own vote is the first of the 40 it needs).
    service_nodes::block_add_result pass(const eth::address& t, const uint128& rate) {
        const auto id = propose(proposal(t, rate));
        service_nodes::block_add_result result;
        while (!votes().at(id).passed)
            result = add(block(true));
        return result;
    }
};

// A proposal passes once yes outweighs no by 40 full votes, the including block's own counting as
// the first yes: here at its 40th block.  It is then the currency's previous rate for the next
// block, whose header so carries it, and pays once it has been the rate for the whole window
// after that.  The passed vote is gone from the state one block later.
TEST(rate_votes, passes_with_the_including_block) {
    vote_driver d;
    const uint128 x{7'000'000'000'000'000'000u};
    const auto id = d.propose(proposal(d.fold(), x));
    const auto h0 = d.state.height;
    EXPECT_EQ(d.votes().at(id).yes, FULL);
    while (d.state.height < h0 + 38)
        d.add(d.block(true));
    ASSERT_TRUE(d.votes().contains(id));
    EXPECT_FALSE(d.votes().at(id).passed);
    EXPECT_EQ(d.votes().at(id).yes, 39 * FULL);
    EXPECT_EQ(d.prev()[FOLD], uint128{});

    auto result = d.add(d.block(true));
    const auto n = d.state.height;
    EXPECT_EQ(result.passed_votes, (std::vector<cryptonote::passed_vote>{{d.fold(), x}}));
    ASSERT_TRUE(d.votes().contains(id));
    EXPECT_TRUE(d.votes().at(id).passed);
    EXPECT_EQ(d.prev()[FOLD], x);
    EXPECT_EQ(cryptonote::block_rates(d.db, n, 2)[FOLD], uint128{});

    // Block N+1's header carries it; the passed vote has no bit in N+1 and is gone after it
    auto next = d.block(true);
    EXPECT_EQ(next.l2_rates[FOLD], x);
    EXPECT_TRUE(next.l2_rate_votes.empty());
    result = d.add(next);
    EXPECT_FALSE(d.votes().contains(id));
    EXPECT_EQ(result.payouts[FOLD], uint128{});
    // N+1's is the first header with it, so it pays from the block whose whole window has it
    for (uint64_t h = n + 2; h <= n + 1 + WINDOW; h++) {
        result = d.add(d.block(true));
        EXPECT_EQ(result.payouts[FOLD], h == n + 1 + WINDOW ? x : uint128{}) << h;
    }
}

// A vote to 0 stops the currency's payouts from the second block after the one it passes in (the
// first whose window includes the following block's header).
TEST(rate_votes, zero_stops_payouts_from_n_plus_2) {
    vote_driver d;
    const uint128 x{5'000'000u};
    d.pass(d.fold(), x);
    for (size_t i = 0; i < WINDOW + 1; i++)
        d.add(d.block(true));
    EXPECT_EQ(d.add(d.block(true)).payouts[FOLD], x);

    d.pass(d.fold(), uint128{});
    const auto n = d.state.height;
    EXPECT_EQ(d.prev()[FOLD], uint128{});
    EXPECT_EQ(d.add(d.block(true)).payouts[FOLD], x);
    EXPECT_EQ(d.state.height, n + 1);
    EXPECT_EQ(cryptonote::block_rates(d.db, n + 1, 2)[FOLD], uint128{});
    EXPECT_EQ(d.add(d.block(true)).payouts[FOLD], uint128{});
}

// The step applies on top of a voted rate as on any other previous rate.
TEST(rate_votes, step_from_a_voted_rate) {
    vote_driver d;
    const uint128 x{1'000'000'000'000u};
    d.pass(d.fold(), x);
    const auto before = service_nodes::serialize_state(d.state);
    auto b = d.block(true);
    b.l2_rates[FOLD] = x + x / 50000 + 1;
    EXPECT_THROW(d.add(b), std::runtime_error);
    EXPECT_EQ(service_nodes::serialize_state(d.state), before);
    b.l2_rates[FOLD] = x + x / 50000;
    EXPECT_NO_THROW(d.add(b));
    EXPECT_EQ(d.prev()[FOLD], x + x / 50000);
}

// A vote still able to pass runs to its 80th block (counting the including one), and passes or
// fails there.
TEST(rate_votes, last_block) {
    for (bool last_yes : {true, false}) {
        vote_driver d;
        const auto id = d.propose(proposal(d.fold(), 5u));
        const auto h0 = d.state.height;
        // 39 full votes ahead after 38 more blocks; then alternating no and yes keeps it at 38 or
        // 39, one short but always reachable until the last block
        while (d.state.height < h0 + 38)
            d.add(d.block(true));
        while (d.state.height < h0 + 78) {
            d.add(d.block((d.state.height + 1 - h0) % 2 == 0));
            ASSERT_TRUE(d.votes().contains(id)) << d.state.height;
            ASSERT_FALSE(d.votes().at(id).passed) << d.state.height;
        }
        EXPECT_EQ(int64_t{d.votes().at(id).yes} - d.votes().at(id).no, 39 * FULL);
        d.add(d.block(last_yes));
        EXPECT_EQ(d.votes().contains(id), last_yes);
        EXPECT_EQ(d.prev()[FOLD], last_yes ? uint128{5u} : uint128{});
    }
}

// A vote fails as soon as not even a full yes from every block left could make it pass.
TEST(rate_votes, fails_when_unreachable) {
    vote_driver d;
    const auto id = d.propose(proposal(d.fold(), 5u));
    const auto h0 = d.state.height;
    // After k no votes it is 1 - k ahead with 79 - k blocks left: unreachable once 80 - 2k < 40
    while (d.state.height < h0 + 20) {
        d.add(d.block(false));
        ASSERT_TRUE(d.votes().contains(id)) << d.state.height;
    }
    d.add(d.block(false));
    EXPECT_FALSE(d.votes().contains(id));
    EXPECT_EQ(d.prev()[FOLD], uint128{});
}

// A passing vote for a token that isn't a currency creates it, at the next index, in the block it
// passes in; the block after's header carries its rate, and it paid nothing before.
TEST(rate_votes, creates_a_currency) {
    vote_driver d;
    const uint128 x{123'456'789u};
    auto result = d.pass(token(1), x);
    EXPECT_EQ(result.passed_votes, (std::vector<cryptonote::passed_vote>{{token(1), x}}));
    ASSERT_EQ(d.tokens.size(), 3);
    EXPECT_EQ(d.tokens[2], token(1));
    EXPECT_EQ(result.payouts.size(), 2);
    EXPECT_EQ(d.prev(), (rates{0u, 0u, x}));
    auto next = d.block(true);
    EXPECT_EQ(next.l2_rates, (rates{0u, 0u, x}));
    result = d.add(next);
    EXPECT_EQ(result.payouts, (rates{0u, 0u, 0u}));
    // A header without it (the length must be the number of currencies) fails
    auto b = d.block(true);
    b.l2_rates.pop_back();
    EXPECT_THROW(d.add(b), std::runtime_error);
}

// Two votes for the same currency passing in one block are kept for that block, and the later in
// txid order is the previous rate.
TEST(rate_votes, two_pass_together) {
    vote_driver d;
    const auto a = proposal(d.fold(), 100u);
    const auto b = proposal(d.fold(), 200u);
    const auto a_id = d.propose(a);
    const auto h0 = d.state.height;
    d.propose(b);
    // A half-weight block voting no on the first and yes on the second puts both 39.5 votes ahead
    // after 39 more blocks
    auto half = d.block(true);
    pulse_round(half, 1);
    ASSERT_TRUE(half.has_pulse());
    const bool a_first = a_id < cryptonote::get_transaction_hash(b);
    half.l2_rate_votes = {!a_first, a_first};
    d.add(half);
    while (d.state.height < h0 + 40)
        d.add(d.block(true));
    EXPECT_EQ(cryptonote::pending_count(d.votes()), 2);
    auto result = d.add(d.block(true));
    EXPECT_EQ(result.passed_votes.size(), 2);
    EXPECT_EQ(d.votes().size(), 2);
    EXPECT_EQ(cryptonote::pending_count(d.votes()), 0);
    EXPECT_EQ(d.prev()[FOLD], a_first ? uint128{200u} : uint128{100u});
    d.add(d.block(true));
    EXPECT_TRUE(d.votes().empty());
}

// A block's votes weigh L2_VOTE_FULL_SCORE / (round + 1), a mined block's in full, and the
// including block's counts as a yes.
TEST(rate_votes, round_weights) {
    vote_driver d;
    const auto tx = proposal(d.fold(), 5u);
    auto b = d.block(true, {tx});
    pulse_round(b, 1);
    d.add(b, {tx});
    const auto id = cryptonote::get_transaction_hash(tx);
    EXPECT_EQ(d.votes().at(id).yes, FULL / 2);
    d.add(d.block(true));
    b = d.block(false);
    pulse_round(b, 2);
    d.add(b);
    b = d.block(false);
    pulse_round(b, 9);
    d.add(b);
    EXPECT_EQ(d.votes().at(id).yes, FULL / 2 + FULL);
    EXPECT_EQ(d.votes().at(id).no, FULL / 3 + FULL / 10);
}

// At most one proposal per currency per block; and a block's proposal and its votes are
// independent.
TEST(rate_votes, proposals_per_block) {
    vote_driver d;
    const auto before = service_nodes::serialize_state(d.state);
    const auto p1 = proposal(d.fold(), 5u), p2 = proposal(d.fold(), 6u);
    EXPECT_THROW(d.add(d.block(true, {p1, p2}), {p1, p2}), std::runtime_error);
    EXPECT_EQ(service_nodes::serialize_state(d.state), before);

    const auto t1 = proposal(token(1), 5u), t2 = proposal(token(2), 6u);
    d.add(d.block(true, {p1, t1, t2}), {p1, t1, t2});
    EXPECT_EQ(d.votes().size(), 3);
    // A proposal for FOLD in the block after: it may vote yes on the pending FOLD one too
    d.add(d.block(true, {p2}), {p2});
    EXPECT_EQ(d.votes().size(), 4);
    for (const auto& [id, vote] : d.votes())
        if (vote.rate == uint128{5u} && vote.token == d.fold())
            EXPECT_EQ(vote.yes, 2 * FULL);
}

// A block needs exactly one vote per pending pool rate vote, and none for one that passed.
TEST(rate_votes, vote_count) {
    vote_driver d;
    d.propose(proposal(d.fold(), 5u));
    auto b = d.block(true);
    b.l2_rate_votes.push_back(true);
    EXPECT_THROW(d.add(b), std::runtime_error);
    b.l2_rate_votes.clear();
    EXPECT_THROW(d.add(b), std::runtime_error);
    b.l2_rate_votes = {false};
    EXPECT_NO_THROW(d.add(b));

    vote_driver p;
    p.pass(p.fold(), 5u);
    auto with_bit = p.block(true);
    ASSERT_TRUE(with_bit.l2_rate_votes.empty());
    with_bit.l2_rate_votes = {true};
    EXPECT_THROW(p.add(with_bit), std::runtime_error);
}

// The pending and passed votes are part of the stored state.
TEST(rate_votes, round_trip) {
    vote_driver d;
    const auto passing_id = d.propose(proposal(d.fold(), 5u));
    const auto h0 = d.state.height;
    while (d.state.height < h0 + 37)
        d.add(d.block(true));
    const auto pending_id = d.propose(proposal(token(3), 9u));
    d.add(d.block(true));
    ASSERT_TRUE(d.votes().at(passing_id).passed);
    ASSERT_FALSE(d.votes().at(pending_id).passed);
    ASSERT_EQ(d.votes().size(), 2);
    ASSERT_EQ(cryptonote::pending_count(d.votes()), 1);
    const auto blob = service_nodes::serialize_state(d.state);
    service_nodes::service_node_list::state_t loaded{nullptr};
    service_nodes::deserialize_state(blob, loaded);
    EXPECT_EQ(loaded.rate_votes, d.state.rate_votes);
    EXPECT_EQ(service_nodes::serialize_state(loaded), blob);
    for (int i = 0; i < 3; i++) {
        auto b = d.block(false);
        auto r1 = d.add_to(loaded, b);
        auto r2 = d.add(b);
        EXPECT_EQ(r1.passed_votes, r2.passed_votes);
        ASSERT_EQ(service_nodes::serialize_state(loaded), service_nodes::serialize_state(d.state));
    }
}

// A pool rate vote of 0 for a token that isn't a currency (as of the block before) is an invalid
// transaction; one for a currency is valid.
TEST(rate_votes, zero_for_a_new_token) {
    vote_driver d;
    EXPECT_FALSE(cryptonote::rate_vote_valid(token(1), 0u, d.tokens));
    EXPECT_TRUE(cryptonote::rate_vote_valid(token(1), 1u, d.tokens));
    EXPECT_TRUE(cryptonote::rate_vote_valid(d.fold(), 0u, d.tokens));

    const auto before = service_nodes::serialize_state(d.state);
    const auto zero_new = proposal(token(1), 0u);
    EXPECT_THROW(d.add(d.block(true, {zero_new}), {zero_new}), std::runtime_error);
    EXPECT_EQ(service_nodes::serialize_state(d.state), before);
    // 0 for an existing currency is fine
    const auto zero_fold = proposal(d.fold(), 0u);
    EXPECT_NO_THROW(d.add(d.block(true, {zero_fold}), {zero_fold}));

    // While a vote that would create the token is still pending it isn't a currency yet
    const auto create_id = d.propose(proposal(token(1), 5u));
    EXPECT_THROW(d.add(d.block(true, {zero_new}), {zero_new}), std::runtime_error);
    while (!d.votes().at(create_id).passed)
        d.add(d.block(true));
    // It is from the block after the one its vote passed in
    EXPECT_NO_THROW(d.add(d.block(true, {zero_new}), {zero_new}));
}

}  // namespace
