// The wallet's reading of a daemon's get_transactions entry.

#include <gtest/gtest.h>
#include <oxenc/hex.h>

#include <nlohmann/json.hpp>

#include "common/guts.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "wallet/wallet2.h"

namespace {

cryptonote::transaction state_change_tx() {
    cryptonote::transaction tx;
    tx.version = cryptonote::txversion::v4_tx_types;
    tx.type = cryptonote::txtype::state_change;
    tx.extra = {0x70, 0x01, 0x02, 0x03};
    return tx;
}

// A whole transaction is accepted with the hash the entry claims for it, if that is its hash, and
// refused if it isn't.
TEST(wallet_pruned_tx, whole_tx_with_its_hash) {
    const auto tx = state_change_tx();
    const auto blob = cryptonote::tx_to_blob(tx);
    const auto hash = cryptonote::get_transaction_hash(tx);

    for (bool give_hash : {false, true}) {
        nlohmann::json entry{{"as_hex", oxenc::to_hex(blob)}};
        if (give_hash)
            entry["tx_hash"] = tools::hex_guts(hash);
        cryptonote::transaction got;
        crypto::hash got_hash;
        EXPECT_TRUE(tools::get_pruned_tx(entry, got, got_hash)) << "tx_hash given: " << give_hash;
        EXPECT_EQ(got_hash, hash);
    }

    auto wrong = hash;
    wrong.data_[0] ^= 1;
    nlohmann::json entry{{"as_hex", oxenc::to_hex(blob)}, {"tx_hash", tools::hex_guts(wrong)}};
    cryptonote::transaction got;
    crypto::hash got_hash;
    EXPECT_FALSE(tools::get_pruned_tx(entry, got, got_hash));
}

}  // namespace
