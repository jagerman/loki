#pragma once

#include <functional>
#include <memory>
#include <unordered_map>
#include <vector>

#include "blockchain_db/testdb.h"
#include "common/guts.h"
#include "crypto/crypto.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_core/blockchain.h"
#include "cryptonote_core/currency_rates.h"
#include "cryptonote_core/service_node_list.h"
#include "fakechain_forks.h"
#include "networks.h"

namespace test {

// A blockchain database holding just the blocks given to it, for the pulse quorum entropy that
// updating the SN list state reads from the blocks before the new one, and for the rates that the
// header rate check and the pool rewards read from them.
struct block_store_db : cryptonote::BaseTestDB {
    std::vector<cryptonote::block> blocks;
    std::unordered_map<crypto::hash, uint64_t> heights;

    void add(const cryptonote::block& b) {
        heights[cryptonote::get_block_hash(b)] = b.get_height();
        if (blocks.size() <= b.get_height())
            blocks.resize(b.get_height() + 1);
        blocks[b.get_height()] = b;
    }

    uint64_t get_block_height(const crypto::hash& h) const override {
        if (auto it = heights.find(h); it != heights.end())
            return it->second;
        throw cryptonote::BLOCK_DNE{"block not in the test store"};
    }
    cryptonote::block get_block_from_height(uint64_t height, size_t* size) const override {
        if (height >= blocks.size())
            throw cryptonote::BLOCK_DNE{"block not in the test store"};
        return blocks[height];
    }
};

// Drives a service node list state through synthetic blocks with state_t::update_from_block, as
// the service node list does for real blocks, but without a blockchain: no rewards database (the
// driver keeps the currencies' tokens, which is all a block's rates need from it, adding those that
// passing votes create as it does), no L2 tracker, no uptime proofs.  An HF23 block's rates are
// checked as blockchain validation does before the update, and its pool rewards looked up as the
// service node list does after it. FAKECHAIN has HF22 from height 1 and HF23 from `hf23_height`
// (which must be above PREFIX), and the state starts after the empty blocks up to PREFIX (so that
// neither HF21's nor HF22's start, which need a rewards database, is ever applied, and pulse
// quorums have their entropy from the start) with `node_count` active, fully funded ETH nodes, each
// with its fee in portions as HF22 nodes have it.
struct sn_state_driver {
    static constexpr uint64_t REQUIREMENT = 25'000'000'000'000;
    // Enough blocks for the entropy of an HF23 pulse quorum of up to 30 nodes
    static constexpr uint64_t PREFIX = 50;

    fakechain_forks forks;
    block_store_db db;
    service_nodes::service_node_list::state_set history;
    service_nodes::service_node_list::state_t state{nullptr};
    std::vector<crypto::public_key> nodes;
    // The reward currencies' tokens, by index (the rewards database's `currencies`): SESH and FOLD,
    // then any that votes create.
    std::vector<eth::address> tokens{
            tools::make_from_hex_guts<eth::address>(
                    cryptonote::get_config(cryptonote::network_type::FAKECHAIN)
                            .ETHEREUM_SESH_TOKEN),
            tools::make_from_hex_guts<eth::address>(
                    cryptonote::get_config(cryptonote::network_type::FAKECHAIN)
                            .ETHEREUM_FOLD_TOKEN)};

    // `customize`, if given, is called on each node's info (with the node's index) before it is
    // added.
    sn_state_driver(
            uint64_t hf23_height,
            size_t node_count,
            const std::function<void(service_nodes::service_node_info&, size_t)>& customize = {}) :
            forks{{{cryptonote::hf::hf7, 0, 0, 0},
                   {cryptonote::hf::hf22_eth_fixup, 0, 1, 0},
                   {cryptonote::hf::hf23_larger_pulse, 0, hf23_height, 0}}} {
        cryptonote::block b = next_block();
        b._height = 0;
        while (true) {
            db.add(b);
            state.height = b.get_height();
            state.block_hash = cryptonote::get_block_hash(b);
            if (state.height == PREFIX)
                break;
            b = next_block();
        }

        for (size_t i = 0; i < node_count; i++) {
            crypto::public_key pubkey;
            crypto::secret_key seckey;
            crypto::generate_keys(pubkey, seckey);
            auto info = std::make_shared<service_nodes::service_node_info>();
            info->registration_height = 0;
            info->registration_hf_version = cryptonote::hf::hf22_eth_fixup;
            info->staking_requirement = REQUIREMENT;
            info->total_contributed = REQUIREMENT;
            auto& c = info->contributors.emplace_back();
            c.amount = REQUIREMENT;
            c.ethereum_address.data_[0] = 1;
            c.ethereum_address.data_[1] = static_cast<unsigned char>(i);
            c.ethereum_address.data_[2] = static_cast<unsigned char>(i >> 8);
            c.ethereum_beneficiary = c.ethereum_address;
            info->operator_ethereum_address = c.ethereum_address;
            info->bls_public_key.data_[0] = static_cast<unsigned char>(i);
            info->bls_public_key.data_[1] = static_cast<unsigned char>(i >> 8);
            info->fee = service_nodes::fee_portions{0};
            if (customize)
                customize(*info, i);
            state.insert_info(pubkey, std::move(info));
            nodes.push_back(pubkey);
        }
    }

    // A block for the next height, of the hard fork in effect there, building on the current
    // state, with nothing in it: from HF23 its rates are their previous rates, and it votes no on
    // every pending pool rate vote.
    cryptonote::block next_block() const {
        cryptonote::block b{};
        b._height = state.height + 1;
        b.major_version =
                cryptonote::get_network_version(cryptonote::network_type::FAKECHAIN, b._height);
        b.minor_version = static_cast<uint8_t>(b.major_version);
        b.prev_id = state.block_hash;
        b.timestamp = 1'700'000'000 + 120 * b._height;
        b.l2_height = 1'000 + b._height;
        if (b.major_version >= cryptonote::feature::CURRENCY_RATES) {
            b.l2_rates = previous_rates(b._height, state);
            b.l2_rate_votes.assign(cryptonote::pending_count(state.rate_votes), false);
        }
        return b;
    }

    // Applies `b` (with `txs`) to `s`, as the service node list does, after checking an HF23
    // block's rates against the driver's top block as blockchain validation does, returning what
    // the update gives the rewards.  If either throws (the block is invalid) `s` is left as it was.
    service_nodes::block_add_result add_to(
            service_nodes::service_node_list::state_t& s,
            const cryptonote::block& b,
            const std::vector<cryptonote::transaction>& txs = {}) const {
        if (b.major_version >= cryptonote::feature::CURRENCY_RATES)
            cryptonote::check_rates(previous_rates(b.get_height(), s), b.l2_rates);
        auto next = s;
        auto result = next.update_from_block(
                db,
                nullptr,
                cryptonote::network_type::FAKECHAIN,
                history,
                nullptr,
                b,
                txs,
                nullptr,
                nullptr);
        s = std::move(next);
        return result;
    }

    // Applies `b` to the driver's state (as add_to, after checking its pool rate vote transactions
    // against the currencies as the service node list does for a main chain block) and stores it as
    // the new top block, returning what the update gives the rewards with, from HF23, the block's
    // pool rewards; adds the currencies that passing votes create, as the rewards database does.
    service_nodes::block_add_result add(
            const cryptonote::block& b, const std::vector<cryptonote::transaction>& txs = {}) {
        if (b.major_version >= cryptonote::feature::CURRENCY_RATES)
            cryptonote::check_rate_vote_txs(txs, tokens);
        auto result = add_to(state, b, txs);
        if (b.major_version >= cryptonote::feature::CURRENCY_RATES)
            result.payouts = cryptonote::pool_rewards(db, b.get_height(), tokens.size());
        for (const auto& vote : result.passed_votes)
            if (std::ranges::find(tokens, vote.token) == tokens.end())
                tokens.push_back(vote.token);
        db.add(b);
        return result;
    }

    // Every currency's previous rate for the block at `height`, as of state `s` (that of the block
    // before) and the driver's top block.
    std::vector<oxen::uint128> previous_rates(
            uint64_t height, const service_nodes::service_node_list::state_t& s) const {
        return cryptonote::previous_rates(db, height, tokens, s.rate_votes);
    }

    // Adds empty blocks up to and including `height`.
    void add_until(uint64_t height) {
        while (state.height < height)
            add(next_block());
    }
};

}  // namespace test
