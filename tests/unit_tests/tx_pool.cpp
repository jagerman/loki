#include <gtest/gtest.h>

#include "blockchain_db/testdb.h"
#include "blockchain_utilities/blockchain_objects.h"
#include "cryptonote_core/cryptonote_core.h"
#include "unit_tests_utils.h"

namespace {
crypto::hash hash_of(unsigned char c) {
    crypto::hash h{};
    h.data()[0] = c;
    return h;
}

const crypto::hash pooled = hash_of(1), missing = hash_of(2);

// A chain of two empty blocks whose pool holds one transaction, `pooled`, with blob "pooled blob"
struct one_pooled_tx : cryptonote::BaseTestDB {
    one_pooled_tx() { m_open = true; }
    uint64_t height() const override { return 2; }
    cryptonote::block get_block_from_height(uint64_t, size_t* = nullptr) const override {
        cryptonote::block b{};
        b.major_version = cryptonote::hf::hf21_eth;
        return b;
    }
    bool get_txpool_tx_blob(const crypto::hash& txid, std::string& bd) const override {
        if (txid != pooled)
            return false;
        bd = "pooled blob";
        return true;
    }
    std::string get_txpool_tx_blob(const crypto::hash& txid) const override {
        std::string bd;
        if (!get_txpool_tx_blob(txid, bd))
            throw cryptonote::DB_ERROR("Tx not found in txpool");
        return bd;
    }
};
}  // namespace

TEST(tx_pool, find_transactions_skips_missing) {
    blockchain_objects_t bc{};
    const cryptonote::test_options options{{{cryptonote::hf::hf7, 0, 0, 0}}};
    ASSERT_TRUE(bc.m_blockchain.init(std::make_unique<one_pooled_tx>(), options));

    std::vector<std::string> blobs{"already there"};
    EXPECT_EQ(bc.m_mempool.find_transactions({pooled, missing}, blobs), 1);
    EXPECT_EQ(blobs, (std::vector<std::string>{"already there", "pooled blob"}));
}

TEST(tx_pool, load_transactions_missing_is_not_a_parse_failure) {
    blockchain_objects_t bc{};
    const cryptonote::test_options options{{{cryptonote::hf::hf7, 0, 0, 0}}};
    ASSERT_TRUE(bc.m_blockchain.init(std::make_unique<one_pooled_tx>(), options));

    unit_test::log_capture logged;
    auto txs = bc.m_mempool.load_transactions({missing});
    ASSERT_EQ(txs.size(), 1);
    EXPECT_FALSE(txs[0]);
    EXPECT_EQ(logged.containing("Failed to parse"), std::vector<std::string>{});
}
