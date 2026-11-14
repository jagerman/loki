#pragma once

#include <cryptonote_basic/hardfork.h>
#include <networks.h>

#include <map>
#include <memory>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "accrued_history.h"
#include "common/uint128.h"

namespace service_nodes {
struct service_node_info;
}

namespace cryptonote {

// The addresses a node's rewards go to, as the reward split pays them.
struct node_recipients {
    // True if the node is paid at ETH addresses (from HF21, except on localdev for a node without
    // one), false if at OXEN addresses.
    bool eth;
    // The address that the node's whole reward goes to, if one does: with a 100% operator fee, or
    // a single contributor staking the whole requirement who also gets the fee.
    std::optional<rewards_address> sole;
    // The operator fee's recipient (when there is no sole recipient)
    rewards_address fee;
};
node_recipients reward_recipients(
        hf hf_version, network_type nettype, const service_nodes::service_node_info& info);
// The share of a node's staking requirement R that a contribution `amount` (no more than R) is, as
// a numerator over 2^64.  With s the number of bits by which R exceeds 64 (0 if R < 2^64), it is
// ⌊amount·2^64 / R*⌋, where R* is R rounded up to a multiple of 2^s: one 128-by-64 division,
// amount·2^(64−s) / (R* >> s).  A requirement below 2^64 is used exactly; so is a larger one with
// s trailing zero bits, as a whole number of an 18-decimal token below 2^82 (some 4.8 million of
// them) has.  For any other, R* > R makes every share round down, so a node's shares never sum to
// more than 2^64.
oxen::uint128 stake_fraction(const oxen::uint128& amount, const oxen::uint128& requirement);
// s, above: the number of bits by which `requirement` exceeds 64.
unsigned stake_fraction_shift(const oxen::uint128& requirement);
// Whether stake_fraction rounds `requirement` up (as it isn't a multiple of 2^s).
bool stake_fraction_rounds_up(const oxen::uint128& requirement);

// The address that a contributor's share goes to
rewards_address contributor_recipient(
        const node_recipients& recipients,
        const service_nodes::service_node_info& info,
        size_t contributor_index);

// A wallet's share of a block's rewards, as a numerator over 2^64: from 0 to REWARD_WEIGHT_WHOLE.
inline constexpr oxen::uint128 REWARD_WEIGHT_WHOLE = oxen::uint128{1u} << 64;

// Every wallet with a nonzero share of the rewards that the payable nodes split, and its share, in
// rewards_address_less order.  The shares sum to at most REWARD_WEIGHT_WHOLE: each node's share is
// 1/N of the whole, and only roundings down are lost.
using reward_weights = std::vector<std::pair<rewards_address, oxen::uint128>>;

using payable_node =
        std::pair<crypto::public_key, std::shared_ptr<const service_nodes::service_node_info>>;

// The weights of the `payable` nodes' wallets, for a block from HF23 (where every node's fee is in
// basis points).  A node's share goes to its sole recipient, if it has one; otherwise its operator
// fee recipient gets the fee as a fraction of 2^64, (bp << 64) / 10000, and each contributor gets
// mulhi(2^64 - fee, frac), where frac is its share of the staking requirement as a fraction of
// 2^64.  Each wallet's shares are summed exactly over all the nodes, and divided by N once.  Throws
// if the shares would exceed the whole (which only nodes contributing more than their requirement
// could make them), or if a node's fee is not in basis points or is above 100%.
reward_weights compute_reward_weights(
        hf hf_version, network_type nettype, std::span<const payable_node> payable);

// The weights of the payable nodes of the most recent block, kept up to date from one block to
// the next: it holds each wallet's sum of per-node shares (which don't depend on N), and for a new
// block takes out the shares of the nodes that left or whose info pointer changed and puts in
// those of the nodes that joined or changed; each weight is then its sum divided by the new N,
// exactly as compute_reward_weights gives it.  An unchanged info pointer means unchanged shares, as
// the infos are copy-on-write; the cache holds their shared_ptrs, so a cached pointer can never be
// one freed and reused for another info.  A change of hard fork (which can change who is paid)
// recomputes everything.
class reward_weights_cache {
  public:
    struct update_stats {
        bool full = false;   // Recomputed from nothing
        size_t removed = 0;  // Nodes whose shares were taken out (a changed node counts in both)
        size_t added = 0;    // Nodes whose shares were put in
    };

    // The weights for `nodes`, which must be sorted by pubkey; `stats`, if given, gets what the
    // update did.  Throws as compute_reward_weights does (and then starts from nothing next time).
    std::shared_ptr<const reward_weights> get(
            hf version,
            network_type nettype,
            const std::vector<payable_node>& nodes,
            update_stats* stats = nullptr);

  private:
    hf hf_version = hf::none;
    std::vector<payable_node> payable;
    std::map<rewards_address, oxen::uint128, rewards_address_less> sums;
    std::shared_ptr<const reward_weights> weights;
};

}  // namespace cryptonote
