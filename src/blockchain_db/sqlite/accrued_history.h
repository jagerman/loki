#pragma once

#include <crypto/eth.h>
#include <cryptonote_basic/cryptonote_basic.h>

#include <array>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

#include "common/uint128.h"

namespace cryptonote {

// How many heights (the current one included) the rewards keep the accrued values of in memory.
// The bls_rewards_request RPC documents that nodes keep balances for 5 blocks back; the rest is
// slack.
inline constexpr uint64_t REWARDS_HISTORY = 8;

// An address that rewards accrue to: an ETH address from HF21 on, an OXEN address before then (and,
// on localdev, for nodes without an ETH address).
using rewards_address = std::variant<eth::address, account_public_address>;

// Orders addresses the way SQLite orders their blobs: bytewise, with a prefix before anything it is
// a prefix of.  Pre-HF21 batch payments are paid in this order, so it is consensus-relevant.
struct rewards_address_less {
    bool operator()(const rewards_address& a, const rewards_address& b) const;
};

// The address and currency that a lifetime row belongs to.
struct lifetime_key {
    rewards_address address;
    currency_index currency = SESH_CURRENCY;

    bool operator==(const lifetime_key&) const = default;
};

// Orders by address (as rewards_address_less), then currency.
struct lifetime_key_less {
    bool operator()(const lifetime_key& a, const lifetime_key& b) const;
};

}  // namespace cryptonote

template <>
struct std::hash<cryptonote::lifetime_key> {
    size_t operator()(const cryptonote::lifetime_key& k) const {
        return std::hash<cryptonote::rewards_address>{}(k.address) ^
               (static_cast<size_t>(k.currency) * 0x9e3779b97f4a7c15ULL);
    }
};

namespace cryptonote {

// The lifetime totals accrued to one address in one currency: the rows of every address from HF21
// on (ETH addresses, and on localdev OXEN addresses of nodes without an ETH address).  The
// claimable amount is lifetime_unlocked_stakes + lifetime_rewards; it isn't stored.
//
// Those two are never subtracted from: their sum is the balance the rewards contract is given, and
// it rejects a balance that isn't higher than the one it has recorded (blocking the address's
// claims until the balance grows past that again).
struct lifetime_row {
    oxen::uint128 lifetime_locked_stakes;
    oxen::uint128 lifetime_unlocked_stakes;
    oxen::uint128 lifetime_liquidated_stakes;
    // Milli-atomic units before HF22, atomic from HF22 on (the stakes are always atomic).
    oxen::uint128 lifetime_rewards;

    bool operator==(const lifetime_row&) const = default;
};

// An address's lifetime claimable balance in one currency (its unlocked stakes and rewards, over
// all time), by the currency's token address, as the rewards contract's updateRewardsBalances takes
// it.
struct claim_balance {
    eth::address token;
    oxen::uint128 amount;

    bool operator==(const claim_balance&) const = default;
};

// The unpaid batch balance of a pre-HF21 OXEN address.
struct oxen_row {
    int64_t amount = 0;  // Milli-atomic OXEN, decreased by each batch payout
    // The block (modulo the batching interval) whose batch payment pays the address.
    int32_t payout_offset = 0;

    bool operator==(const oxen_row&) const = default;
};

// The accrued rows of one kind (Key -> Row) at each of the REWARDS_HISTORY most recent heights: the
// BLS rewards signing is asked for balances at those, and a rewind within them restores without a
// replay.
//
// Each key has a ring of slots, indexed by height modulo REWARDS_HISTORY, each holding the key's
// values at one height along with that height.  Invariants:
// - The held heights are [oldest(), newest()], at most REWARDS_HISTORY of them; held() is false
//   (nothing is held) after a rewind below oldest(), until a reset.
// - advance() only ever adds newest() + 1, and writes the slot of that height for every key
//   (copying the previous slot forward for those the block doesn't change), so a key has a slot for
//   every held height from the one it first appeared at.
// - A slot is valid only for a held height, at or after the key's first height, and only if the
//   height stored in it is that height.  Every read checks all three; a slot holding another height
//   is a bug, which reads report (loudly) rather than ever returning its values.
// - A rewind invalidates every slot above the height it rewinds to, and drops the keys that first
//   appeared above it, so nothing from the abandoned heights can be read as a value at a lower
//   height.
//
// Not thread-safe: RewardsDB serialises access to it.
template <typename Key, typename Row, typename KeyLess>
class accrued_history {
  public:
    using rows = std::vector<std::pair<Key, Row>>;
    // The changes one block makes: the new row of each key that it changes, or nullopt for one
    // whose row it removes.
    using changes = std::map<Key, std::optional<Row>, KeyLess>;

    // The result of a lookup
    struct lookup_result {
        // False if the height isn't held (or if, which would be a bug, the slot for it holds
        // another height's values); the values there are then unknown.
        bool known = false;
        // The key's row at the height, if known and it has one.
        std::optional<Row> row;
    };

    // Starts over with only `height` held, whose rows are `start` (in any order).
    void reset(uint64_t height, const rows& start);

    // Adds `height`, which must be newest() + 1, as the newest rows with `block_changes` applied;
    // the oldest height drops out once REWARDS_HISTORY are held.
    void advance(uint64_t height, const changes& block_changes);

    // Drops the heights above `height`.  If `height` is below oldest(), nothing is held any more.
    void rewind(uint64_t height);

    bool held() const { return !nothing_held; }
    bool contains(uint64_t height) const {
        return !nothing_held && height >= min_height && height <= current;
    }
    uint64_t newest() const { return current; }
    uint64_t oldest() const { return min_height; }

    lookup_result lookup(const Key& key, uint64_t height) const;

    // Calls `f` with each row at `height`, which must be contained, in no particular order.  Throws
    // if a slot for the height holds another height's values.
    void for_each(uint64_t height, const std::function<void(const Key&, const Row&)>& f) const;

    // All the rows at `height`, which must be contained, ordered by KeyLess.
    rows snapshot_rows(uint64_t height) const;

  private:
    static constexpr uint64_t INVALID_HEIGHT = std::numeric_limits<uint64_t>::max();

    struct slot_values {
        uint64_t height = INVALID_HEIGHT;  // The height these are the values at
        // False at heights where the key has no row (e.g. after a removal)
        bool present = false;
        Row row;
    };

    struct wallet {
        uint64_t first_height = 0;
        // The height it was removed at (e.g. by the HF21 transition, or a pre-HF21 payout leaving
        // nothing), while it still has no row: lookups below it still find its earlier rows, and a
        // rewind below it un-removes it.  Once it is at or below min_height, the key has no row at
        // any height held, and is dropped.
        std::optional<uint64_t> removed_height;
        std::array<slot_values, REWARDS_HISTORY> ring{};
    };

    std::unordered_map<Key, wallet> wallets;
    uint64_t min_height = 0;
    uint64_t current = 0;
    bool nothing_held = false;

    static size_t slot(uint64_t height) { return height % REWARDS_HISTORY; }

    // The row of `w` at `height`, which must be contained; unknown only if the slot for it holds
    // another height (which it logs, and asserts on).
    lookup_result row_at(const wallet& w, uint64_t height) const;

    friend struct accrued_history_test_access;
};

using lifetime_history = accrued_history<lifetime_key, lifetime_row, lifetime_key_less>;
using oxen_history = accrued_history<rewards_address, oxen_row, rewards_address_less>;
// Each currency's carry: the part of its rewards not yet paid out (see RewardsDB), which only
// nonzero ones have a row for.
using carry_history = accrued_history<currency_index, oxen::uint128, std::less<currency_index>>;

using lifetime_rows = lifetime_history::rows;
using oxen_rows = oxen_history::rows;
using lifetime_changes = lifetime_history::changes;
using oxen_changes = oxen_history::changes;
using carry_changes = carry_history::changes;

}  // namespace cryptonote
