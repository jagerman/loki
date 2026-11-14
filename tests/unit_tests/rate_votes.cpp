#include <gtest/gtest.h>

#include <random>
#include <set>

#include "common/uint128_format.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_core/currency_rates.h"
#include "cryptonote_core/ethereum_transactions.h"
#include "cryptonote_core/pulse.h"
#include "l2_tracker/l2_tracker.h"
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

    // What the next block's rates go by, as Blockchain::next_block_rate_context gives it.
    cryptonote::rate_context ctx() const {
        return {tokens,
                prev(),
                votes(),
                cryptonote::in_sesh_window(cryptonote::network_type::FAKECHAIN, state.height + 1)};
    }

    // The next block as a producer following the policy makes it for `reading`: its rates the
    // expected ones, its votes truthful, and its proposals (pool rate vote transactions, for the
    // block's l2_height and our chain) the policy's, which go in `txs`.
    cryptonote::block policy_block(
            const std::vector<eth::currency_rate>& reading,
            std::vector<cryptonote::transaction>& txs) const {
        const auto chain_id =
                cryptonote::get_config(cryptonote::network_type::FAKECHAIN).ETHEREUM_CHAIN_ID;
        const auto rc = ctx();
        auto b = next_block();
        b.l2_rates = rc.expected_rates(reading);
        b.l2_rate_votes = rc.vote_bits(reading);
        txs.clear();
        for (const auto& [t, x] : rc.proposals(reading, 30)) {
            eth::event::PoolRateVote vote{chain_id, b.l2_height};
            vote.token = t;
            vote.rate = x;
            txs.push_back(eth::make_event_tx(b.major_version, vote));
            b.tx_hashes.push_back(cryptonote::get_transaction_hash(txs.back()));
        }
        b.tx_eth_count = txs.size();
        return b;
    }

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

// A block votes yes on a proposal only if it brings the rate closer to the reading.
TEST(rate_votes, vote_rule) {
    using cryptonote::rate_vote_yes;
    EXPECT_TRUE(
            rate_vote_yes(90u, 70u, 100u));  // the rate at 100 and the reading at 70: 90 is closer
    EXPECT_TRUE(rate_vote_yes(60u, 70u, 100u));   // and so is 60 (overshooting by less)
    EXPECT_FALSE(rate_vote_yes(40u, 70u, 100u));  // 40 overshoots by as much: not closer
    EXPECT_FALSE(rate_vote_yes(30u, 70u, 100u));
    EXPECT_FALSE(rate_vote_yes(110u, 70u, 100u));
    EXPECT_TRUE(rate_vote_yes(110u, 130u, 100u));  // and upwards
    EXPECT_FALSE(rate_vote_yes(5u, 0u, 0u));       // nothing beats an exact rate
    EXPECT_TRUE(rate_vote_yes(0u, 0u, 5u));
    EXPECT_TRUE(rate_vote_yes(5u, 7u, 0u));  // a new currency's rate from 0
}

// "Differs by more than t basis points" is relative to the value compared against; from 0, any
// change does.
TEST(rate_votes, trigger) {
    using cryptonote::differs_by_more_than;
    EXPECT_FALSE(differs_by_more_than(0u, 0u, 30));
    EXPECT_TRUE(differs_by_more_than(1u, 0u, 30));
    EXPECT_FALSE(differs_by_more_than(10'030u, 10'000u, 30));
    EXPECT_TRUE(differs_by_more_than(10'031u, 10'000u, 30));
    EXPECT_FALSE(differs_by_more_than(9'970u, 10'000u, 30));
    EXPECT_TRUE(differs_by_more_than(9'969u, 10'000u, 30));
    EXPECT_TRUE(differs_by_more_than(0u, 1u, 30));
    // No overflow at the top of the range
    const uint128 max{~uint64_t{0}, ~uint64_t{0}};
    EXPECT_FALSE(differs_by_more_than(max, max - max / 10000 * 30, 30 + 1));
    EXPECT_TRUE(differs_by_more_than(max / 2, max, 30));
}

crypto::hash txid(uint8_t i) {
    crypto::hash h{};
    h.data()[0] = i;
    return h;
}

using reading = std::vector<eth::currency_rate>;

// Each pending vote is voted on against the reading of its token (0 if unlisted) and its token's
// previous rate (0 if not a currency); a passed vote gets no vote, and one of 0 for a token that
// isn't a currency is never voted for.
TEST(rate_votes, vote_bits) {
    vote_driver d;
    cryptonote::rate_context rc{d.tokens, {0u, 1000u}, {}};
    rc.votes[txid(1)] = {.token = d.fold(), .rate = 900u};
    rc.votes[txid(2)] = {.token = token(4), .rate = 50u};
    rc.votes[txid(3)] = {.token = d.fold(), .rate = 1u, .passed = true};
    rc.votes[txid(4)] = {.token = token(5), .rate = 0u};
    // The FOLD vote (900, against FOLD's 1000), the new token's (50, against 0), and the 0 one
    EXPECT_EQ(
            rc.vote_bits(reading{{d.fold(), 800u}, {token(4), 60u}}),
            (std::vector<bool>{true, true, false}));
    EXPECT_EQ(
            rc.vote_bits(reading{{d.fold(), 1000u}, {token(4), 10u}, {token(5), 0u}}),
            (std::vector<bool>{false, false, false}));
    // Neither listed: FOLD reads as 0, which 900 is closer to than 1000 is; the new token has no
    // reading, read as 0, which 50 isn't closer to than 0
    EXPECT_EQ(rc.vote_bits(reading{}), (std::vector<bool>{true, false, false}));
    // A rate that a vote passed for in the block before is the previous rate it is voted against
    rc.prev[FOLD] = 800u;
    EXPECT_EQ(rc.vote_bits(reading{{d.fold(), 1000u}}), (std::vector<bool>{true, false, false}));
}

// The producer policy: propose the reading where it differs by more than the trigger from the
// previous rate and, if one vote for the token is pending, from that vote's rate; never with two
// pending (a passed vote isn't pending); never 0 for a token that isn't a currency.
TEST(rate_votes, proposals) {
    vote_driver d;
    const auto fold = d.fold();
    cryptonote::rate_context rc{d.tokens, {0u, 1'000'000u}, {}};
    using r = std::vector<eth::currency_rate>;
    // Within the trigger: nothing; beyond it: the reading, 0 included
    EXPECT_EQ(rc.proposals(r{{fold, 1'003'000u}}, 30), r{});
    EXPECT_EQ(rc.proposals(r{{fold, 1'003'001u}}, 30), (r{{fold, 1'003'001u}}));
    EXPECT_EQ(rc.proposals(r{{fold, 0u}}, 30), (r{{fold, 0u}}));
    // A currency the reading doesn't list reads as 0; a new token from the reading is proposed,
    // but not at 0
    EXPECT_EQ(rc.proposals(r{{token(5), 7u}}, 30), (r{{fold, 0u}, {token(5), 7u}}));
    EXPECT_EQ(rc.proposals(r{{fold, 1'000'000u}, {token(5), 0u}}, 30), r{});
    // One pending vote for FOLD at 2,000,000: a reading near it isn't proposed again, one far from
    // both is; a passed one doesn't count
    rc.votes[txid(1)] = {.token = fold, .rate = 2'000'000u};
    rc.votes[txid(2)] = {.token = fold, .rate = 7u, .passed = true};
    EXPECT_EQ(rc.proposals(r{{fold, 2'005'000u}}, 30), r{});
    EXPECT_EQ(rc.proposals(r{{fold, 1'500'000u}}, 30), (r{{fold, 1'500'000u}}));
    // The trigger goes by the previous rate, which a passed vote sets
    rc.prev[FOLD] = 1'500'000u;
    EXPECT_EQ(rc.proposals(r{{fold, 1'500'000u}}, 30), r{});
    // Two pending: nothing more
    rc.votes[txid(3)] = {.token = fold, .rate = 1'500'000u};
    EXPECT_EQ(rc.proposals(r{{fold, 3'000'000u}}, 30), r{});
}

// A pulse validator signs a proposal only if it is exactly one of the rates given, from our chain,
// for the block's l2_height.
TEST(rate_votes, signing_rule) {
    const reading rd{{token(1), 100u}, {token(2), 200u}, {token(1), 300u}};
    auto vote = [](uint64_t chain, uint64_t l2_height, uint8_t t, uint64_t x) {
        eth::event::PoolRateVote v{chain, l2_height};
        v.token = token(t);
        v.rate = x;
        return v;
    };
    EXPECT_TRUE(pulse::rate_proposal_acceptable(vote(42, 1000, 1, 100), 42, 1000, rd));
    EXPECT_TRUE(pulse::rate_proposal_acceptable(vote(42, 1000, 2, 200), 42, 1000, rd));
    EXPECT_FALSE(pulse::rate_proposal_acceptable(vote(41, 1000, 1, 100), 42, 1000, rd));
    EXPECT_FALSE(pulse::rate_proposal_acceptable(vote(42, 999, 1, 100), 42, 1000, rd));
    EXPECT_FALSE(pulse::rate_proposal_acceptable(vote(42, 1000, 1, 101), 42, 1000, rd));
    EXPECT_FALSE(pulse::rate_proposal_acceptable(vote(42, 1000, 1, 300), 42, 1000, rd));
    EXPECT_FALSE(pulse::rate_proposal_acceptable(vote(42, 1000, 3, 0), 42, 1000, rd));
}

eth::event::PoolRateVote rate_vote_event(
        uint64_t chain_id, uint64_t l2_height, const eth::address& t, const uint128& x) {
    eth::event::PoolRateVote v{chain_id, l2_height};
    v.token = t;
    v.rate = x;
    return v;
}

// The reading of each token: the listed rate, else 0 for a currency (every one, SESH and FOLD
// included), else none; and the token readings, currencies first, without a token that isn't a
// currency at 0.
TEST(rate_votes, token_readings) {
    vote_driver d;
    auto tokens = d.tokens;
    tokens.push_back(token(7));
    const cryptonote::rate_context rc{tokens, {0u, 0u, 1000u}, {}};
    const auto sesh = tokens[0];
    using r = std::vector<eth::currency_rate>;
    const r rd{{token(3), 5u}, {d.fold(), 7u}, {d.fold(), 8u}, {token(7), 0u}, {token(6), 0u}};
    EXPECT_EQ(rc.reading_of(rd, d.fold()), uint128{7u});
    EXPECT_EQ(rc.reading_of(rd, token(7)), uint128{});
    EXPECT_EQ(rc.reading_of(rd, token(3)), uint128{5u});
    EXPECT_EQ(rc.reading_of(rd, token(6)), uint128{});
    EXPECT_EQ(rc.reading_of(rd, sesh), uint128{});
    EXPECT_EQ(rc.reading_of(rd, token(4)), std::nullopt);
    EXPECT_EQ(rc.token_readings(r{}), (r{{sesh, 0u}, {d.fold(), 0u}, {token(7), 0u}}));
    EXPECT_EQ(
            rc.token_readings(rd), (r{{sesh, 0u}, {d.fold(), 7u}, {token(7), 0u}, {token(3), 5u}}));
}

// What a pulse validator signs (and so what a template takes from the mempool, which goes by the
// same rule), given the token readings: a currency the reading doesn't list only at 0; a token that
// is neither listed nor a currency not at all; a listed token only at exactly its reading, 0
// included for a currency, never for a token that isn't one.
TEST(rate_votes, signing_rule_unlisted) {
    vote_driver d;
    const cryptonote::rate_context rc{d.tokens, {1000u, 1000u}, {}};
    const auto sesh = d.tokens[0];
    auto acceptable = [&](const reading& rd,
                          const eth::address& t,
                          const uint128& x,
                          uint64_t l2_height = 1000) {
        return pulse::rate_proposal_acceptable(
                rate_vote_event(42, l2_height, t, x), 42, 1000, rc.token_readings(rd));
    };
    const reading rd{{token(1), 5u}, {sesh, 0u}, {token(2), 0u}};
    // FOLD, unlisted: 0 only
    EXPECT_TRUE(acceptable(rd, d.fold(), 0u));
    EXPECT_FALSE(acceptable(rd, d.fold(), 1u));
    EXPECT_FALSE(acceptable(rd, d.fold(), 1000u));
    EXPECT_FALSE(acceptable(rd, d.fold(), 0u, 999));
    // Neither listed nor a currency: nothing
    EXPECT_FALSE(acceptable(rd, token(3), 0u));
    EXPECT_FALSE(acceptable(rd, token(3), 5u));
    // Listed: exactly the reading, 0 included for a currency
    EXPECT_TRUE(acceptable(rd, sesh, 0u));
    EXPECT_FALSE(acceptable(rd, sesh, 1000u));
    EXPECT_TRUE(acceptable(rd, token(1), 5u));
    EXPECT_FALSE(acceptable(rd, token(1), 0u));
    // A token that isn't a currency, listed at 0: not even 0
    EXPECT_FALSE(acceptable(rd, token(2), 0u));
}

// Whatever the state and the reading, every proposal the producer policy makes is one that a pulse
// validator with the same reading signs and adds to its mempool when the block includes it, and a
// valid transaction; and no block gets two for one token (which consensus forbids).
TEST(rate_votes, proposals_are_signed) {
    vote_driver d;
    const auto chain_id =
            cryptonote::get_config(cryptonote::network_type::FAKECHAIN).ETHEREUM_CHAIN_ID;
    std::mt19937_64 rng{42};
    auto random_rate = [&](const uint128& near) -> uint128 {
        switch (rng() % 4) {
            case 0: return uint128{};
            case 1: return uint128{rng(), rng()} >> (rng() % 128);
            default: return near + near / 10000 * (rng() % 64) - near / 10000 * (rng() % 64);
        }
    };
    size_t proposed = 0, unlisted_currencies = 0, zero_ratings = 0;
    for (int i = 0; i < 1000; i++) {
        cryptonote::rate_context rc{d.tokens, {}, {}};
        rc.tokens.push_back(token(9));
        rc.tokens.push_back(token(8));
        for (size_t c = 0; c < rc.tokens.size(); c++)
            rc.prev.push_back(random_rate(uint128{rng()} << 40));
        auto prev_of = [&](const eth::address& t) {
            auto it = std::ranges::find(rc.tokens, t);
            return it == rc.tokens.end() ? uint128{} : rc.prev[it - rc.tokens.begin()];
        };
        std::vector<eth::address> tokens{token(1), token(2)};
        tokens.insert(tokens.end(), rc.tokens.begin(), rc.tokens.end());
        for (size_t v = rng() % 4; v > 0; v--) {
            crypto::hash id;
            for (auto& b : id)
                b = static_cast<unsigned char>(rng());
            const auto& t = tokens[rng() % tokens.size()];
            rc.votes.emplace(
                    id,
                    cryptonote::rate_vote{
                            .token = t,
                            .rate = random_rate(prev_of(t) + 1'000'000),
                            .passed = rng() % 4 == 0});
        }
        reading rd;
        for (const auto& t : tokens)
            for (int n = rng() % 2 + (rng() % 8 == 0); n > 0; n--)
                rd.push_back({t, random_rate(prev_of(t) + 1'000'000)});
        std::shuffle(rd.begin(), rd.end(), rng);
        auto listing = [&](const eth::address& t) {
            return std::ranges::find(rd, t, &eth::currency_rate::token);
        };
        for (const auto& t : rc.tokens)
            if (listing(t) == rd.end())
                unlisted_currencies++;

        const uint64_t l2_height = rng() % 1'000'000;
        const auto readings = rc.token_readings(rd);
        const auto candidates = pulse::rate_proposal_candidates(chain_id, l2_height, readings);
        std::set<eth::address> seen;
        for (const auto& [t, x] : rc.proposals(rd, rng() % 100)) {
            const auto vote = rate_vote_event(chain_id, l2_height, t, x);
            EXPECT_TRUE(pulse::rate_proposal_acceptable(vote, chain_id, l2_height, readings));
            EXPECT_NE(std::find(candidates.begin(), candidates.end(), vote), candidates.end());
            EXPECT_TRUE(cryptonote::rate_vote_valid(t, x, rc.tokens));
            EXPECT_TRUE(seen.insert(t).second);
            proposed++;
            if (auto it = listing(t); it != rd.end())
                EXPECT_EQ(x, it->per_block);
            else {
                EXPECT_EQ(x, uint128{});
                EXPECT_NE(prev_of(t), uint128{});
                zero_ratings++;
            }
        }
    }
    // Make sure the random cases include plenty of unlisted currencies, and proposals for them
    EXPECT_GT(proposed, 500);
    EXPECT_GT(unlisted_currencies, 1000);
    EXPECT_GT(zero_ratings, 100);
}

// From a reading to a new rate: producers following the policy propose it once, every block votes
// truthfully on it, it passes, and the next header carries it.
TEST(rate_votes, policy_end_to_end) {
    vote_driver d;
    const uint128 R = uint128{42u} * 1'000'000'000'000'000'000u;
    const reading rd{{d.fold(), R}};
    size_t proposed = 0;
    std::vector<cryptonote::transaction> txs;
    for (int i = 0; i < 60 && d.prev()[FOLD] != R; i++) {
        auto b = d.policy_block(rd, txs);
        proposed += txs.size();
        d.add(b, txs);
    }
    EXPECT_EQ(proposed, 1);
    EXPECT_EQ(d.prev()[FOLD], R);
    auto b = d.policy_block(rd, txs);
    EXPECT_EQ(b.l2_rates[FOLD], R);
    EXPECT_TRUE(txs.empty());
    d.add(b, txs);
    EXPECT_TRUE(d.votes().empty());
    EXPECT_TRUE(d.ctx().proposals(rd, 30).empty());
}

// A currency the pool stops listing: producers propose 0 for it, validators sign that, every block
// votes yes, and once it passes the currency stays registered at rate 0, paying 0 from the second
// block after.
TEST(rate_votes, unlisted_end_to_end) {
    vote_driver d;
    const uint128 x{1'000'000'000'000u};
    d.pass(d.fold(), x);
    for (size_t i = 0; i < WINDOW + 1; i++)
        d.add(d.block(true));
    const reading rd{{d.tokens[0], 0u}};
    std::vector<cryptonote::transaction> txs;
    std::vector<eth::address> proposed;
    service_nodes::block_add_result last;
    for (int i = 0; i < 60 && d.prev()[FOLD] != 0; i++) {
        auto b = d.policy_block(rd, txs);
        const auto readings = d.ctx().token_readings(rd);
        for (const auto& tx : txs) {
            eth::event::PoolRateVote vote;
            ASSERT_TRUE(eth::extract_event(tx, vote, nullptr));
            ASSERT_TRUE(pulse::rate_proposal_acceptable(
                    vote,
                    cryptonote::get_config(cryptonote::network_type::FAKECHAIN).ETHEREUM_CHAIN_ID,
                    b.l2_height,
                    readings));
            proposed.push_back(vote.token);
        }
        last = d.add(b, txs);
    }
    EXPECT_EQ(proposed, std::vector{d.fold()});
    EXPECT_EQ(d.prev()[FOLD], uint128{});
    EXPECT_EQ(d.tokens.size(), 2);
    // The block it passed in and the one after still pay (from the headers before)...
    EXPECT_GT(last.payouts[FOLD], uint128{});
    EXPECT_GT(d.add(d.policy_block(rd, txs), txs).payouts[FOLD], uint128{});
    // ...and the next pays nothing
    EXPECT_EQ(d.add(d.policy_block(rd, txs), txs).payouts[FOLD], uint128{});
    EXPECT_TRUE(d.ctx().proposals(rd, 30).empty());
}

// In the SESH window SESH reads as 0 whatever the pool reports, so its expected rate steps
// towards 0 and votes on it go by 0, and no vote may propose a rate for it; out of it, SESH is like
// any other currency.
TEST(rate_votes, sesh_window_reading) {
    vote_driver d;
    const auto sesh = d.tokens[cryptonote::SESH_CURRENCY];
    const uint128 R{1'000'000'000'000u};
    const reading rd{{sesh, R * 3}, {d.fold(), 0u}};
    cryptonote::rate_context in{d.tokens, {R, 0u}, {}, true}, out{d.tokens, {R, 0u}, {}, false};
    using r = std::vector<eth::currency_rate>;

    EXPECT_EQ(in.reading_of(rd, sesh), uint128{});
    EXPECT_EQ(out.reading_of(rd, sesh), R * 3);
    EXPECT_EQ(in.token_readings(rd), (r{{d.fold(), 0u}}));
    EXPECT_EQ(out.token_readings(rd), (r{{sesh, R * 3}, {d.fold(), 0u}}));
    EXPECT_EQ(in.proposals(rd, 30), r{});
    EXPECT_EQ(out.proposals(rd, 30), (r{{sesh, R * 3}}));
    EXPECT_EQ(in.expected_rates(rd), (rates{R - R / 25000, 0u}));
    EXPECT_EQ(out.expected_rates(rd), (rates{R + R / 50000, 0u}));
    // A vote for SESH at 2R (which can't be pending in the window, but shows what it reads):
    // against 0, 2R isn't closer than R; against the pool's 3R, it is
    in.votes[txid(1)] = out.votes[txid(1)] = {.token = sesh, .rate = R * 2};
    EXPECT_EQ(in.vote_bits(rd), std::vector{false});
    EXPECT_EQ(out.vote_bits(rd), std::vector{true});
}

// In the SESH window a pulse validator signs no proposal for SESH (and so a template takes none),
// not even one of exactly 0, which its reading would be; out of it, one of exactly its reading.
TEST(rate_votes, sesh_window_signing) {
    vote_driver d;
    const auto sesh = d.tokens[cryptonote::SESH_CURRENCY];
    const uint128 R{1'000'000'000'000u};
    const cryptonote::rate_context in{d.tokens, {0u, 0u}, {}, true},
            out{d.tokens, {0u, 0u}, {}, false};
    auto acceptable = [&](const cryptonote::rate_context& rc, const reading& rd, const uint128& x) {
        return pulse::rate_proposal_acceptable(
                rate_vote_event(42, 1000, sesh, x), 42, 1000, rc.token_readings(rd));
    };
    EXPECT_FALSE(acceptable(in, reading{{sesh, R}}, 0u));
    EXPECT_FALSE(acceptable(in, reading{{sesh, R}}, R));
    EXPECT_FALSE(acceptable(in, reading{}, 0u));
    EXPECT_TRUE(acceptable(out, reading{{sesh, R}}, R));
    EXPECT_FALSE(acceptable(out, reading{{sesh, R}}, 0u));
    EXPECT_TRUE(acceptable(out, reading{}, 0u));
}

// The SESH window covers the first SESH_OVERRIDE_BLOCKS HF23 blocks: in its last two blocks a pool
// rate vote for SESH is invalid, a nonzero SESH rate fails the ordinary rate check, and the policy
// makes no SESH proposal (nor does a pulse validator sign one); in the first block after it, the
// vote is valid and the policy proposes it.
TEST(rate_votes, sesh_window_boundaries) {
    vote_driver d;
    constexpr auto nettype = cryptonote::network_type::FAKECHAIN;
    const uint64_t end = HF23_HEIGHT + cryptonote::SESH_OVERRIDE_BLOCKS;
    EXPECT_FALSE(cryptonote::in_sesh_window(nettype, HF23_HEIGHT - 1));
    EXPECT_TRUE(cryptonote::in_sesh_window(nettype, HF23_HEIGHT));
    d.add_until(end - 3);
    const auto sesh = d.tokens[cryptonote::SESH_CURRENCY];
    const uint128 R{1'000'000'000'000u};
    const reading rd{{sesh, R}};
    const auto chain_id = cryptonote::get_config(nettype).ETHEREUM_CHAIN_ID;
    std::vector<cryptonote::transaction> txs;
    for (uint64_t height : {end - 2, end - 1, end}) {
        SCOPED_TRACE("height HF23 + " + std::to_string(height - HF23_HEIGHT));
        const bool window = height < end;
        auto b = d.block(true);
        ASSERT_EQ(b.get_height(), height);
        EXPECT_EQ(cryptonote::in_sesh_window(nettype, height), window);

        const auto vote_tx = proposal(sesh, R);
        auto state = d.state;
        if (window)
            EXPECT_THROW(d.add_to(state, d.block(true, {vote_tx}), {vote_tx}), std::runtime_error);
        else
            EXPECT_NO_THROW(d.add_to(state, d.block(true, {vote_tx}), {vote_tx}));

        auto nonzero = b;
        nonzero.l2_rates[cryptonote::SESH_CURRENCY] = 1u;
        state = d.state;
        EXPECT_THROW(d.add_to(state, nonzero), std::runtime_error);

        const auto rc = d.ctx();
        EXPECT_EQ(rc.sesh_window, window);
        EXPECT_EQ(
                pulse::rate_proposal_acceptable(
                        rate_vote_event(chain_id, b.l2_height, sesh, R),
                        chain_id,
                        b.l2_height,
                        rc.token_readings(rd)),
                !window);
        auto pb = d.policy_block(rd, txs);
        EXPECT_EQ(txs.size(), window ? 0 : 1);
        ASSERT_NO_THROW(d.add(pb, txs));
    }
    EXPECT_EQ(d.votes().size(), 1);
}

}  // namespace
