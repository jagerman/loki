#include "cryptonote_basic/miner.h"

#include <atomic>
#include <chrono>
#include <stdexcept>
#include <thread>

#include "cryptonote_config.h"
#include "gtest/gtest.h"

using namespace std::literals;

namespace {

enum class template_outcome { ok, fail, throws };

// The template callback stands in for Blockchain::create_next_miner_block_template, which throws
// when asked for an HF21+ template without an L2 provider.  The block-found callback refreshes the
// template the way core::handle_block_found does, so the refresh runs on the mining thread.  Every
// hash meets difficulty 1, so each worker finds a block on its first hash.
class MinerTemplateFailure : public ::testing::Test {
  protected:
    std::atomic<template_outcome> outcome{template_outcome::ok};
    std::atomic<bool> refresh_on_block_found{true};

    cryptonote::miner miner{
            [](const cryptonote::block&, uint64_t, unsigned int, crypto::hash& h) {
                h = crypto::null<crypto::hash>;
                return true;
            },
            [this](cryptonote::block&, cryptonote::block_verification_context&) {
                return !refresh_on_block_found || miner.on_block_chain_update();
            },
            [this](cryptonote::block& b,
                   const cryptonote::account_public_address&,
                   cryptonote::difficulty_type& diffic,
                   uint64_t& height,
                   uint64_t& expected_reward,
                   const std::string&) {
                switch (outcome.load()) {
                    case template_outcome::ok: break;
                    case template_outcome::fail: return false;
                    case template_outcome::throws:
                        throw std::logic_error{"Cannot create a block template"};
                }
                b = {};
                // HF21+ blocks have no miner tx, which the miner's block hash logging would need
                b.major_version = cryptonote::feature::ETH_BLS;
                diffic = 1;
                height = 1;
                expected_reward = 0;
                return true;
            }};

    // start() only succeeds once the stop triggered by a failed refresh has joined the old mining
    // threads, so a successful restart is also what makes it safe to destroy the miner.
    void expect_stopped_then_restartable() {
        auto deadline = std::chrono::steady_clock::now() + 5s;
        while (miner.is_mining() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(10ms);
        ASSERT_FALSE(miner.is_mining());

        outcome = template_outcome::ok;
        refresh_on_block_found = false;
        while (!miner.start({}, 1)) {
            ASSERT_LT(std::chrono::steady_clock::now(), deadline);
            std::this_thread::sleep_for(10ms);
        }
        EXPECT_TRUE(miner.stop());
        EXPECT_FALSE(miner.is_mining());
    }
};

}  // namespace

TEST_F(MinerTemplateFailure, start_when_template_throws) {
    outcome = template_outcome::throws;
    bool started = true;
    EXPECT_NO_THROW(started = miner.start({}, 1));
    EXPECT_FALSE(started);
    EXPECT_FALSE(miner.is_mining());
}

TEST_F(MinerTemplateFailure, start_when_template_fails) {
    outcome = template_outcome::fail;
    EXPECT_FALSE(miner.start({}, 1));
    EXPECT_FALSE(miner.is_mining());
}

TEST_F(MinerTemplateFailure, refresh_after_found_block_throws) {
    ASSERT_TRUE(miner.start({}, 1));
    outcome = template_outcome::throws;
    expect_stopped_then_restartable();
}

TEST_F(MinerTemplateFailure, refresh_after_found_block_fails) {
    ASSERT_TRUE(miner.start({}, 1));
    outcome = template_outcome::fail;
    expect_stopped_then_restartable();
}

TEST_F(MinerTemplateFailure, refresh_from_other_thread_throws) {
    refresh_on_block_found = false;
    ASSERT_TRUE(miner.start({}, 1));
    outcome = template_outcome::throws;
    bool refreshed = true;
    EXPECT_NO_THROW(refreshed = miner.on_block_chain_update());
    EXPECT_FALSE(refreshed);
    expect_stopped_then_restartable();
}
