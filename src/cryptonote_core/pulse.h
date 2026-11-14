#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

#include "common/formattable.h"
#include "crypto/crypto.h"                      // crypto::hash ...
#include "cryptonote_basic/cryptonote_basic.h"  // pulse_random_value
#include "cryptonote_config.h"                  // cryptonote::network_type ...
#include "l2_tracker/events.h"

namespace cryptonote {
class core;
class Blockchain;
};  // namespace cryptonote

namespace eth {
struct currency_rate;
}

namespace pulse {
using clock = std::chrono::system_clock;
using time_point = std::chrono::time_point<clock>;

enum struct message_type : uint8_t {
    invalid,
    handshake,
    handshake_bitset,
    block_template,
    random_value_hash,
    random_value,
    block_signature,
};

constexpr std::string_view to_string(message_type type) {
    using namespace std::literals;
    switch (type) {
        case message_type::invalid: return "Invalid"sv;
        case message_type::handshake: return "Handshake"sv;
        case message_type::handshake_bitset: return "Handshake Bitset"sv;
        case message_type::block_template: return "Block Template"sv;
        case message_type::random_value_hash: return "Random Value Hash"sv;
        case message_type::random_value: return "Random Value"sv;
        case message_type::block_signature: return "Block Signature"sv;
    }
    return "Invalid2"sv;
}

struct message {
    message_type type;
    uint16_t quorum_position;
    uint8_t round;
    crypto::signature signature;  // Signs the contents of the message, proving it came from the
                                  // node at quorum_position

    using block_and_txes = std::pair<std::string, std::vector<std::string>>;
    std::variant<
            std::monostate,
            bitset_t,
            block_and_txes,
            crypto::hash,
            cryptonote::pulse_random_value,
            crypto::signature>
            payload;  // Contained type dependent on `type`

    // clang-format off
    template <message_type Type>
    using payload_t =
        std::conditional_t<Type == message_type::handshake_bitset, bitset_t,
        std::conditional_t<Type == message_type::block_template, block_and_txes,
        std::conditional_t<Type == message_type::random_value_hash, crypto::hash,
        std::conditional_t<Type == message_type::random_value, cryptonote::pulse_random_value,
        std::conditional_t<Type == message_type::block_signature, crypto::signature, void>>>>>;
    // clang-format on

    template <message_type Type>
        requires(!std::is_void_v<payload_t<Type>>)
    auto& get() const {
        return std::get<payload_t<Type>>(payload);
    }
    template <message_type Type>
        requires(!std::is_void_v<payload_t<Type>>)
    auto& get() {
        return std::get<payload_t<Type>>(payload);
    }
};

struct timings {
    time_point genesis_timestamp;
    time_point prev_timestamp;

    time_point ideal_timestamp;
    time_point r0_timestamp;
    time_point miner_fallback_timestamp;
};

// Opaque holder class for the private internal implementation; an external pulse caller constructs
// this, then calls it like a function (i.e. `operator()`) to deliver new messages, and periodically
// to trigger stage/round advancement.  The holder is essentially a shared_ptr and so can be copied
// without duplicating the underlying pulse state.
class pulse {
  private:
    std::shared_ptr<void> impl;

  public:
    pulse() = default;
    explicit pulse(cryptonote::core& core);

    // Finishes initialization, taking the quorumnet_state pointer (because quorumnet itself depends
    // on a pulse object).
    void init(void* quorumnet_state);

    // The pulse object should be called periodically to check for pulse state advancement (i.e.
    // from timeouts, next rounds etc.).  It can also be invoked to deliver a message when incoming,
    // external messages arrive: if `msg` is not nullptr, then the message will be processed before
    // the state is rechecked (so that incoming messages can immediately trigger state changes).
    void operator()(const message* msg = nullptr) const;
};

// Calculate the current Pulse round active depending on the 'time' elapsed since round 0 started
// for a block. r0_timestamp: The timestamp that round 0 starts at for the desired block (this
// timestamp can be calculated via 'pulse::get_round_timings'). round: (Optional) Set to the round
// that is currently active when the function returns true. return: False when enough 'time' has
// elapsed such that Pulse round has overflowed 255 and Pulse blocks are no longer possible to
// generate.
bool convert_time_to_round(
        cryptonote::network_type nettype,
        const time_point& time,
        const time_point& r0_timestamp,
        uint8_t* round);
std::optional<timings> get_round_timings(
        const cryptonote::Blockchain& blockchain, uint64_t height, uint64_t prev_timestamp);

// The hash that a pulse message's signature signs, for a round (of hard fork `hf`) building on the
// block `top_block_hash`.  All of `msg` but its signature must be set.
crypto::hash msg_signature_hash(
        cryptonote::hf hf, const crypto::hash& top_block_hash, const message& msg);

// What a pulse validator knows when deciding whether to sign a block template's l2_height and
// l2_reward.
struct l2_reward_check {
    uint64_t block_l2_height;
    uint64_t block_l2_reward;
    // The validator's L2 tracker's synced and safe heights.
    uint64_t synced_height;
    uint64_t safe_height;
    // The network's L2_MAX_PRODUCER_LAG_BLOCKS.
    uint64_t max_lag;
    // The pool reward rate of the slot holding `block_l2_height`, if the validator has it.
    std::optional<uint64_t> rate;
    // The l2_reward range the block is allowed (Blockchain::l2_reward_range).
    uint64_t min_reward;
    uint64_t max_reward;
};

struct l2_reward_verdict {
    enum class outcome {
        accept,
        above_synced,    // l2_height is above the validator's synced height
        too_far_behind,  // l2_height is more than max_lag below the validator's safe height
        rate_unknown,    // the validator doesn't have the rate of l2_height's slot
        mismatch,        // l2_reward isn't `expected`
    };
    outcome result;
    // The lowest l2_height accepted.
    uint64_t min_l2_height = 0;
    // The l2_reward the block must have: the rate clamped into the allowed range.  Set when the
    // rate is known (`accept` and `mismatch`).
    uint64_t expected = 0;
};

// Decides whether a pulse validator signs a block, as far as its l2_height and l2_reward go: the
// l2_height must be no higher than the validator's synced height and no more than `max_lag` below
// its safe height, and l2_reward must be exactly the rate of the slot holding the block's
// l2_height, clamped into the allowed range (which is what an honest producer sets).
l2_reward_verdict check_l2_reward(const l2_reward_check& check);

// The l2_height part of check_l2_reward alone (ignoring the l2_reward fields), which is all of it
// that applies from HF23, whose blocks have no l2_reward.
l2_reward_verdict check_l2_height(const l2_reward_check& check);

// Whether a pulse validator signs a block (whose l2_height is `block_l2_height`) including the pool
// rate vote `vote`, given `reading`, the cryptonote::rate_context::token_readings for its reading
// of the pool at that height's slot: only for an exact proposal of one of them (so 0 for a currency
// the pool doesn't list, nothing for a token that is neither listed nor a currency, and never 0 for
// a token that isn't a currency), from our chain, for the block's own l2_height (which keeps a
// later proposal of the same rate a different transaction).
bool rate_proposal_acceptable(
        const eth::event::PoolRateVote& vote,
        uint64_t chain_id,
        uint64_t block_l2_height,
        std::span<const eth::currency_rate> reading);

// The pool rate votes that a pulse validator, given `reading` as for rate_proposal_acceptable,
// adds to its mempool when a block at l2_height `block_l2_height` includes them: one per entry of
// `reading`, from our chain (`chain_id`), for that l2_height.  The producer doesn't relay its
// proposals, so this has to include every one it makes that rate_proposal_acceptable accepts.
std::vector<eth::event::PoolRateVote> rate_proposal_candidates(
        uint64_t chain_id, uint64_t block_l2_height, std::span<const eth::currency_rate> reading);

}  // namespace pulse

template <>
inline constexpr bool formattable::via_to_string<pulse::message_type> = true;
