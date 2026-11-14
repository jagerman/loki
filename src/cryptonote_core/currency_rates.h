#pragma once

#include <map>
#include <span>
#include <utility>
#include <vector>

#include "common/uint128.h"
#include "crypto/eth.h"
#include "crypto/hash.h"
#include "cryptonote_config.h"
#include "serialization/crypto.h"
#include "serialization/map.h"
#include "serialization/serialization.h"

namespace eth {
struct currency_rate;
}
namespace cryptonote {
class transaction;
}

namespace cryptonote {

// The lowest and highest rate a currency can have in a block whose previous rate for it is `prev`:
// at most prev/L2_REWARD_MAX_DECREASE_DIVISOR below and prev/L2_REWARD_MAX_INCREASE_DIVISOR above,
// but no higher than the largest uint128 (so that the range always holds `prev`, however high a
// vote set it).  So a rate of 0 stays at 0, and one below either divisor can't move that way.
constexpr std::pair<oxen::uint128, oxen::uint128> rate_step_range(const oxen::uint128& prev) {
    constexpr oxen::uint128 max{~uint64_t{0}, ~uint64_t{0}};
    const auto up = prev / L2_REWARD_MAX_INCREASE_DIVISOR;
    return {prev - prev / L2_REWARD_MAX_DECREASE_DIVISOR, up > max - prev ? max : prev + up};
}

// Checks a block's l2_rates against `prev`, every currency's previous rate by currency index: one
// rate for each currency, each within rate_step_range of its previous rate.  Throws
// std::runtime_error naming the first that isn't.
void check_rates(std::span<const oxen::uint128> prev, std::span<const oxen::uint128> rates);

// A pool rate vote: the proposal, in a block's transaction, that a currency's rate become `rate`,
// creating the currency if its token isn't one yet.  Every block after the one that included it
// votes on it (its l2_rate_votes) until it passes or fails.
//
// A vote that passes in block N sets its currency's previous rate for block N+1 (see
// previous_rates): N+1's header carries that rate or one a step from it, and N+1's own pool reward
// still comes from the headers before it, so the rate pays from N+2, the first block whose window
// includes N+1's header.  A vote to 0 so stops a currency's payouts from N+2.
struct rate_vote {
    eth::address token;
    oxen::uint128 rate;
    // The height of the block that included the proposal, which counts as its first yes vote.
    uint64_t height_added = 0;
    // The weights of the yes and no votes so far (L2_VOTE_FULL_SCORE for a full vote).
    uint32_t yes = 0;
    uint32_t no = 0;
    // Whether it passed in the block that the votes are as of.  A passed vote stays for that one
    // block (for the next block's previous rates) with no further votes, and goes with the next.
    bool passed = false;

    // A vote passes once its yes votes outweigh its no votes by this much...
    static constexpr int64_t PASS_MARGIN = 40 * int64_t{L2_VOTE_FULL_SCORE};
    // ...within this many blocks, counting the one that included it.
    static constexpr uint64_t BLOCKS = 80;

    bool operator==(const rate_vote&) const = default;

    // Whether its votes have reached the margin to pass.
    bool margin_reached() const { return int64_t{yes} - int64_t{no} >= PASS_MARGIN; }

    // Whether, as of the block at `height` and not having passed, the vote has failed: its last
    // block has been, or not even a full yes from every block left could make it pass.
    bool failed(uint64_t height) const {
        const uint64_t last = height_added + BLOCKS - 1;
        if (height >= last)
            return true;
        const auto left = static_cast<int64_t>(last - height);
        return int64_t{yes} - int64_t{no} + left * L2_VOTE_FULL_SCORE < PASS_MARGIN;
    }

    template <class Archive>
    void serialize_object(Archive& ar) {
        field(ar, "token", token);
        field_varint(ar, "rate", rate);
        field_varint(ar, "height_added", height_added);
        field_varint(ar, "yes", yes);
        field_varint(ar, "no", no);
        uint8_t p = passed;
        field_varint(ar, "passed", p);
        if constexpr (Archive::is_deserializer)
            passed = p;
    }
};

// The pool rate votes of the SN list state, by the id of the transaction that proposed each: those
// still pending, which a block votes on in this order (its l2_rate_votes), and those that passed in
// the state's own block.
using rate_votes = std::map<crypto::hash, rate_vote>;

// A vote that passed: its token and rate.
struct passed_vote {
    eth::address token;
    oxen::uint128 rate;

    bool operator==(const passed_vote&) const = default;
};

// The number of `votes` still pending (the number of l2_rate_votes the next block must have).
size_t pending_count(const rate_votes& votes);

// Adds the proposal of transaction `txid` that `token`'s rate become `rate`, included in the block
// at `height`, which votes yes on it with `weight`.  Throws std::runtime_error if that block
// already proposed a rate for the same token (a block may propose one per token) or the vote is a
// known one.
void add_proposal(
        rate_votes& votes,
        const crypto::hash& txid,
        const eth::address& token,
        const oxen::uint128& rate,
        uint64_t height,
        uint32_t weight);

// Updates `votes` for the block at `height`: drops the votes that passed in the block before (whose
// previous rates the block's header has been checked against), then counts the block's votes,
// `bits` (one per pending vote, in `votes` order) of `weight` each, marking each vote that passes
// and dropping each that fails.  Returns the votes that passed, in `votes` order.  Throws
// std::runtime_error if there isn't one bit per pending vote.
std::vector<passed_vote> tally_rate_votes(
        rate_votes& votes, const std::vector<bool>& bits, uint32_t weight, uint64_t height);

// Whether a pool rate vote for `token` at `rate` is a valid transaction, given `tokens`, every
// currency's token as of the block before the one including it: one at rate 0 must be for an
// existing currency (a vote to 0 can't create one).
bool rate_vote_valid(
        const eth::address& token, const oxen::uint128& rate, std::span<const eth::address> tokens);

// Checks that every pool rate vote among a block's transactions is rate_vote_valid for `tokens`,
// every currency's token as of the block before.  Throws std::runtime_error if one isn't.  (Run on
// the main chain only, where `tokens` follows the chain: an alt chain may have its own currencies.)
void check_rate_vote_txs(std::span<const transaction> txs, std::span<const eth::address> tokens);

// What the rates of the next block go by.
struct rate_context {
    // Each currency's token address, by currency index.
    std::vector<eth::address> tokens;
    // Each currency's previous rate (previous_rates: the rate check_rates checks the next block's
    // against), by currency index.
    std::vector<oxen::uint128> prev;
    // The pool rate votes of the SN list state as of the block before.
    rate_votes votes;

    // The l2_rates that the next block must have for `reading`, the pool's reading at the slot of
    // the block's l2_height: each currency's rate in the reading (its first, if listed more than
    // once; 0 if not listed), clamped into rate_step_range of its previous rate.  (A producer sets
    // exactly these, and a pulse validator signs only a block with them.)
    std::vector<oxen::uint128> expected_rates(std::span<const eth::currency_rate> reading) const;
};

}  // namespace cryptonote
