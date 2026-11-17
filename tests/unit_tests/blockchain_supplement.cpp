#include <gtest/gtest.h>

#include "blockchain_db/testdb.h"
#include "blockchain_utilities/blockchain_objects.h"
#include "cryptonote_core/cryptonote_core.h"

namespace {
// A chain of two blocks, neither with any transactions (nor a miner tx, as from HF21)
struct two_empty_blocks : cryptonote::BaseTestDB {
    two_empty_blocks() { m_open = true; }
    uint64_t height() const override { return 2; }
    cryptonote::block get_block_from_height(uint64_t, size_t* = nullptr) const override {
        cryptonote::block b{};
        b.major_version = cryptonote::hf::hf21_eth;
        return b;
    }
};
}  // namespace

TEST(blockchain_supplement, pruned_blocks_without_transactions) {
    blockchain_objects_t bc{};
    const cryptonote::test_options options{{{cryptonote::hf::hf7, 0, 0, 0}}};
    ASSERT_TRUE(bc.m_blockchain.init(std::make_unique<two_empty_blocks>(), options));

    std::vector<cryptonote::Blockchain::BlockData> blocks;
    uint64_t total_height = 0, start_height = 0;
    ASSERT_TRUE(bc.m_blockchain.find_blockchain_supplement(
            /*req_start_block=*/1,
            /*qblock_ids=*/{},
            blocks,
            total_height,
            start_height,
            /*pruned=*/true,
            /*get_miner_tx_hash=*/false,
            /*max_count=*/10));
    EXPECT_EQ(start_height, 1);
    EXPECT_EQ(total_height, 2);
    ASSERT_EQ(blocks.size(), 1);
    EXPECT_TRUE(blocks[0].txs.empty());
}
