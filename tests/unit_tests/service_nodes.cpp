// Copyright (c) 2018, The Loki Project
// 
// All rights reserved.
// 
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
// 
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
// 
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
// 
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
// 
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
// 
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include "gtest/gtest.h"
#include "cryptonote_core/service_node_list.h"
#include "cryptonote_core/service_node_voting.h"
#include "cryptonote_core/cryptonote_tx_utils.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/verification_context.h"
#include "cryptonote_config.h"
#include "cryptonote_core/pulse.h"
#include "oxen_economy.h"
#include "networks.h"

#include <sodium/crypto_generichash.h>
#include <sodium/crypto_sign.h>

#include <algorithm>

TEST(service_nodes, staking_requirement)
{
  // NOTE: Thanks for the values @Sonofotis
  const uint64_t atomic_epsilon = cryptonote::DEFAULT_DUST_THRESHOLD;

  // LHS of Equation
  // Try underflow
  {
    uint64_t height = 100;
    uint64_t mainnet_requirement   = service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);
    ASSERT_EQ(mainnet_requirement,  (45000 * oxen::COIN));
  }

  // Starting height for mainnet
  {
    // NOTE: The maximum staking requirement is 50,000, in atomic units is 50,000,000,000,000 < int64 range (2^63-1)
    // so casting is safe.
    uint64_t height = 101250;
    int64_t mainnet_requirement  = (int64_t)service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);

    ASSERT_EQ(mainnet_requirement,  (45000 * oxen::COIN));
  }

  // Check the requirements are decreasing
  {
    uint64_t height = 209250;
    int64_t mainnet_requirement  = (int64_t)service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);

    int64_t  mainnet_expected = 29643'670390000;
    int64_t  mainnet_delta    = std::abs(mainnet_requirement - mainnet_expected);
    ASSERT_LT(mainnet_delta, atomic_epsilon);
  }

  // NOTE: Staking Requirement Algorithm Switch 2
  // Sliftly after the boundary when the scheme switches over to a smooth emissions curve to 15k
  {
    uint64_t height = 235987;
    int64_t  mainnet_requirement  = (int64_t)service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);

    int64_t  mainnet_expected = 27164'648610000;
    int64_t  mainnet_delta    = std::abs(mainnet_requirement - mainnet_expected);
    ASSERT_LT(mainnet_delta, atomic_epsilon);
  }

  // Check staking requirement on height whose value is different with different floating point rounding modes, we expect FE_TONEAREST.
  {
    uint64_t height = 373200;
    int64_t  mainnet_requirement  = (int64_t)service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);

    int64_t  mainnet_expected = 20839'644149350;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // NOTE: Staking Requirement Algorithm Switch: Integer Math Variant ^____^
  {
    uint64_t height = 450000;
    uint64_t mainnet_requirement  = service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);

    uint64_t  mainnet_expected = 18898'351896001;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // Just before drop to 15k
  {
    uint64_t height = 641110;
    uint64_t mainnet_requirement  = service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);

    uint64_t mainnet_expected = 16396'730529714;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // 15k requirement begins
  {
    uint64_t height = 641111;
    uint64_t mainnet_requirement = service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);

    uint64_t mainnet_expected = 15000 * oxen::COIN;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }

  // into the Future
  {
    uint64_t height = 800'000;
    uint64_t mainnet_requirement = service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);

    uint64_t mainnet_expected = 15000 * oxen::COIN;
    ASSERT_EQ(mainnet_requirement, mainnet_expected);
  }
}

// The pre-HF13 mainnet requirement is exactly what the chain was built with (by double arithmetic on
// x86-64), which on x87 (32-bit x86) doubles is off by one at 483 of these heights and forks a
// replaying node off the chain at 135202.
TEST(service_nodes, staking_requirement_pre_hf13_exact)
{
  constexpr auto MAINNET = cryptonote::network_type::MAINNET;
  // The first heights where x87 differs, with the pre-HF11 formula (102266) and with the HF11 one
  // (236016), and the two that change the mainnet SN list (113154 and 135202).
  EXPECT_EQ(service_nodes::get_default_staking_requirement(MAINNET, 102266), 44810328192503);
  EXPECT_EQ(service_nodes::get_default_staking_requirement(MAINNET, 113154), 42841114108176);
  EXPECT_EQ(service_nodes::get_default_staking_requirement(MAINNET, 135202), 39188086076254);
  EXPECT_EQ(service_nodes::get_default_staking_requirement(MAINNET, 236016), 27162761993078);

  // FNV-1a over the little-endian requirements at every height from the SN hard fork to HF13, as
  // the doubles computed them on x86-64.
  uint64_t hash = 0xcbf29ce484222325;
  for (uint64_t height = 101250; height < 385824; height++) {
    uint64_t req = service_nodes::get_default_staking_requirement(MAINNET, height);
    for (int i = 0; i < 8; i++) {
      hash ^= (req >> (8 * i)) & 0xff;
      hash *= 0x100000001b3;
    }
  }
  EXPECT_EQ(hash, 0x28e937e20442148b);
}

static bool verify_vote(service_nodes::quorum_vote_t const &vote,
                        uint64_t latest_height,
                        cryptonote::vote_verification_context &vvc,
                        service_nodes::quorum const &quorum)
{
  bool result = service_nodes::verify_vote_age(vote, latest_height, vvc);
  result &= service_nodes::verify_vote_signature(cryptonote::hf_max, vote, vvc, quorum);
  return result;
}

TEST(service_nodes, vote_validation)
{
  // Generate a quorum and the voter
  cryptonote::keypair service_node_voter{hw::get_device("default")};
  int voter_index = 0;

  service_nodes::service_node_keys voter_keys;
  voter_keys.pub = service_node_voter.pub;
  voter_keys.key = service_node_voter.sec;

  service_nodes::quorum state = {};
  {
    state.validators.resize(10);
    state.workers.resize(state.validators.size());

    for (size_t i = 0; i < state.validators.size(); ++i)
    {
      state.validators[i] = (i == voter_index) ? service_node_voter.pub : cryptonote::keypair{hw::get_device("default")}.pub;
      state.workers[i] = cryptonote::keypair{hw::get_device("default")}.pub;
    }
  }

  // Valid vote
  uint64_t block_height = 70;
  service_nodes::quorum_vote_t valid_vote = service_nodes::make_state_change_vote(block_height, voter_index, 1 /*worker_index*/, service_nodes::new_state::decommission,0, voter_keys);
  {
    cryptonote::vote_verification_context vvc = {};
    bool result = verify_vote(valid_vote, block_height, vvc, state);
    if (!result)
      std::cout << cryptonote::print_vote_verification_context(vvc, &valid_vote) << std::endl;

    ASSERT_TRUE(result);
  }

  // Voters validator index out of bounds
  {
    auto vote           = valid_vote;
    vote.index_in_group = state.validators.size() + 10;
    vote.signature      = service_nodes::make_signature_from_vote(vote, voter_keys);

    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Voters worker index out of bounds
  {
    auto vote                      = valid_vote;
    vote.state_change.worker_index = state.workers.size() + 10;
    vote.signature = service_nodes::make_signature_from_vote(vote, voter_keys);

    cryptonote::vote_verification_context vvc = {};
    bool result = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Signature not valid
  {
    auto vote = valid_vote;
    cryptonote::keypair other_voter{hw::get_device("default")};
    vote.signature = {};

    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(vote, block_height, vvc, state);
    ASSERT_FALSE(result);
  }

  // Vote too old
  {
    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(valid_vote, 1 /*latest_height*/, vvc, state);
    ASSERT_FALSE(result);
  }

  // Vote too far in the future
  {
    cryptonote::vote_verification_context vvc = {};
    bool result                               = verify_vote(valid_vote, block_height + 10000, vvc, state);
    ASSERT_FALSE(result);
  }
}

TEST(service_nodes, tx_extra_state_change_validation)
{
  // Generate a quorum and the voter
  std::array<service_nodes::service_node_keys, 10> voters = {};

  service_nodes::quorum state = {};
  {
    state.validators.resize(voters.size());
    state.workers.resize(voters.size());

    for (size_t i = 0; i < state.validators.size(); ++i)
    {
      cryptonote::keypair voter{hw::get_device("default")};
      voters[i].pub = voter.pub;
      voters[i].key = voter.sec;
      state.validators[i] = voters[i].pub;
      state.workers[i]    = cryptonote::keypair{hw::get_device("default")}.pub;
    }
  }

  // Valid state_change
  cryptonote::tx_extra_service_node_state_change valid_state_change = {};
  auto hf_version = cryptonote::hf::hf11_infinite_staking;
  const uint64_t HEIGHT = 100;
  {
    valid_state_change.block_height       = HEIGHT - 1;
    valid_state_change.service_node_index = 1;
    valid_state_change.votes.reserve(voters.size());
    for (size_t i = 0; i < voters.size(); ++i)
    {
      cryptonote::tx_extra_service_node_state_change::vote vote = {};
      vote.validator_index                                    = i;
      vote.signature = service_nodes::make_signature_from_tx_state_change(valid_state_change, voters[i]);
      valid_state_change.votes.push_back(vote);
    }

    cryptonote::tx_verification_context tvc = {};
    bool result = service_nodes::verify_tx_state_change(valid_state_change, HEIGHT, tvc, state, hf_version);
    if (!result)
      std::cout << cryptonote::print_tx_verification_context(tvc) << std::endl;
    ASSERT_TRUE(result);
  }

  // State Change has insufficient votes
  {
    auto state_change = valid_state_change;
    while (state_change.votes.size() >= service_nodes::STATE_CHANGE_MIN_VOTES_TO_CHANGE_STATE)
      state_change.votes.pop_back();

    cryptonote::tx_verification_context tvc = {};
    bool result = service_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has duplicated voter
  {
    auto state_change     = valid_state_change;
    state_change.votes[0] = state_change.votes[1];

    cryptonote::tx_verification_context tvc = {};
    bool result = service_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has one voter with invalid signature
  {
    auto state_change               = valid_state_change;
    state_change.votes[0].signature = state_change.votes[1].signature;

    cryptonote::tx_verification_context tvc = {};
    bool result = service_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change has one voter with index out of bounds
  {
    auto state_change                     = valid_state_change;
    state_change.votes[0].validator_index = state.validators.size() + 10;

    cryptonote::tx_verification_context tvc = {};
    bool result = service_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change service node index is out of bounds
  {
    auto state_change               = valid_state_change;
    state_change.service_node_index = state.workers.size() + 10;

    cryptonote::tx_verification_context tvc = {};
    bool result = service_nodes::verify_tx_state_change(state_change, HEIGHT, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change too old
  {
    auto state_change                         = valid_state_change;
    cryptonote::tx_verification_context tvc = {};
    bool result                               = service_nodes::verify_tx_state_change(state_change, 0, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }

  // State Change too new
  {
    auto state_change                         = valid_state_change;
    cryptonote::tx_verification_context tvc = {};
    bool result                               = service_nodes::verify_tx_state_change(state_change, HEIGHT + 1000, tvc, state, hf_version);
    ASSERT_FALSE(result);
  }
}

static auto fake_portions(std::initializer_list<uint64_t> portions_in) {
    std::vector<std::pair<cryptonote::account_public_address, uint64_t>> portions_out;
    portions_out.reserve(portions_in.size());
    cryptonote::account_public_address null_addr{};
    for (auto& p : portions_in)
        portions_out.emplace_back(null_addr, p);
    return portions_out;
}

TEST(service_nodes, min_portions)
{

  auto hf_version = cryptonote::hf::hf9_service_nodes;
  // Test new contributors can *NOT* stake to a registration with under 25% of the total stake if there is more than 25% available.
  {
    ASSERT_FALSE(service_nodes::check_service_node_portions(hf_version, fake_portions({0, cryptonote::old::STAKING_PORTIONS})));
  }

  {
    const auto small = cryptonote::old::STAKING_PORTIONS / oxen::MAX_CONTRIBUTORS_V1 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - small;
    ASSERT_FALSE(service_nodes::check_service_node_portions(hf_version, fake_portions({small, rest})));
  }

  constexpr auto MIN_PORTIONS_HF19 = cryptonote::old::STAKING_PORTIONS / oxen::MAX_CONTRIBUTORS_HF19;

  {
    /// TODO: fix this test
    const auto small = MIN_PORTIONS_HF19 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - small - cryptonote::old::STAKING_PORTIONS / 2;
    ASSERT_FALSE(service_nodes::check_service_node_portions(hf_version, fake_portions({cryptonote::old::STAKING_PORTIONS / 2, small, rest})));
  }

  {
    const auto small = MIN_PORTIONS_HF19 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - small - 2 * MIN_PORTIONS_HF19;
    ASSERT_FALSE(service_nodes::check_service_node_portions(hf_version, fake_portions({MIN_PORTIONS_HF19, MIN_PORTIONS_HF19, small, rest})));
  }

  // Test new contributors *CAN* stake as the last person with under 25% if there is less than 25% available.

  // Two contributers
  {
    const auto large = 4 * (cryptonote::old::STAKING_PORTIONS / 5);
    const auto rest = cryptonote::old::STAKING_PORTIONS - large;
    bool result = service_nodes::check_service_node_portions(hf_version, fake_portions({large, rest}));
    ASSERT_TRUE(result);
  }

  // Three contributers
  {
    const auto half = cryptonote::old::STAKING_PORTIONS / 2 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 2 * half;
    bool result = service_nodes::check_service_node_portions(hf_version, fake_portions({half, half, rest}));
    ASSERT_TRUE(result);
  }

  // Four contributers
  {
    const auto third = cryptonote::old::STAKING_PORTIONS / 3 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 3 * third;
    bool result = service_nodes::check_service_node_portions(hf_version, fake_portions({third, third, third, rest}));
    ASSERT_TRUE(result);
  }

  // ===== After hard fork v11 =====
  hf_version = cryptonote::hf::hf11_infinite_staking;

  {
    ASSERT_FALSE(service_nodes::check_service_node_portions(hf_version, fake_portions({0, cryptonote::old::STAKING_PORTIONS})));
  }

  {
    const auto small = MIN_PORTIONS_HF19 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - small;
    ASSERT_FALSE(service_nodes::check_service_node_portions(hf_version, fake_portions({small, rest})));
  }

  {
    const auto small = cryptonote::old::STAKING_PORTIONS / 8;
    const auto rest = cryptonote::old::STAKING_PORTIONS - small - cryptonote::old::STAKING_PORTIONS / 2;
    ASSERT_FALSE(service_nodes::check_service_node_portions(hf_version, fake_portions({cryptonote::old::STAKING_PORTIONS / 2, small, rest})));
  }

  {
    const auto small = MIN_PORTIONS_HF19 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - small - 2 * MIN_PORTIONS_HF19;
    ASSERT_FALSE(service_nodes::check_service_node_portions(hf_version, fake_portions({MIN_PORTIONS_HF19, MIN_PORTIONS_HF19, small, rest})));
  }

  // Test new contributors *CAN* stake as the last person with under 25% if there is less than 25% available.

  // Two contributers
  {
    const auto large = 4 * (cryptonote::old::STAKING_PORTIONS / 5);
    const auto rest = cryptonote::old::STAKING_PORTIONS - large;
    bool result = service_nodes::check_service_node_portions(hf_version, fake_portions({large, rest}));
    ASSERT_TRUE(result);
  }

  // Three contributers
  {
    const auto half = cryptonote::old::STAKING_PORTIONS / 2 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 2 * half;
    bool result = service_nodes::check_service_node_portions(hf_version, fake_portions({half, half, rest}));
    ASSERT_TRUE(result);
  }

  // Four contributers
  {
    const auto third = cryptonote::old::STAKING_PORTIONS / 3 - 1;
    const auto rest = cryptonote::old::STAKING_PORTIONS - 3 * third;
    bool result = service_nodes::check_service_node_portions(hf_version, fake_portions({third, third, third, rest}));
    ASSERT_TRUE(result);
  }

  // New test for hf_v11: allow less than 25% stake in the presence of large existing contributions
  {
    const auto large = cryptonote::old::STAKING_PORTIONS / 2;
    const auto small_1 = cryptonote::old::STAKING_PORTIONS / 6;
    const auto small_2 = cryptonote::old::STAKING_PORTIONS / 6;
    const auto rest = cryptonote::old::STAKING_PORTIONS - large - small_1 - small_2;
    bool result = service_nodes::check_service_node_portions(hf_version, fake_portions({large, small_1, small_2, rest}));
    ASSERT_TRUE(result);
  }

}


// Test minimum stake contributions (should test pre and post this change)
TEST(service_nodes, min_stake_amount)
{
  /// pre v11
  uint64_t height            = 101250;
  auto hf_version = cryptonote::hf::hf9_service_nodes;
  uint64_t stake_requirement = service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);
  {
    const uint64_t reserved = stake_requirement / 2;
    const uint64_t min_stake = service_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_EQ(min_stake, stake_requirement / 4);
  }

  {
    const uint64_t reserved = 5 * stake_requirement / 6;
    const uint64_t min_stake = service_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_EQ(min_stake, stake_requirement / 6);
  }

  /// post v11
  hf_version = cryptonote::hf::hf11_infinite_staking;
  stake_requirement = service_nodes::get_default_staking_requirement(cryptonote::network_type::MAINNET, height);
  {
    // 50% reserved, with 1 contribution, max of 4- the minimum stake should be (50% / 3)
    const uint64_t reserved  = stake_requirement / 2;
    const uint64_t remaining = stake_requirement - reserved;
    uint64_t min_stake = service_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1 /*num_contributions_locked*/);
    ASSERT_EQ(min_stake, remaining / 3);

    // As above, but with 2 contributions locked up, minimum stake should be (50% / 2)
    min_stake = service_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 2 /*num_contributions_locked*/);
    ASSERT_EQ(min_stake, remaining / 2);
  }

  {
    /// Cannot contribute less than 25% under normal circumstances
    const uint64_t reserved = stake_requirement / 4;
    const uint64_t min_stake = service_nodes::get_min_node_contribution(hf_version, stake_requirement, reserved, 1);
    ASSERT_FALSE(min_stake <= stake_requirement / 6);
  }

  {
    // Cannot contribute less than 25% as first contributor
    const uint64_t min_stake = service_nodes::get_min_node_contribution(hf_version, stake_requirement, 0, 0/*num_contributions_locked*/);
    ASSERT_TRUE(min_stake >= stake_requirement / 4);
  }

}

// Test service node receive rewards proportionate to the amount they contributed.
TEST(service_nodes, service_node_rewards_proportional_to_portions)
{
  {
    const auto reward_a = cryptonote::get_portion_of_reward(cryptonote::old::STAKING_PORTIONS/2, oxen::COIN);
    const auto reward_b = cryptonote::get_portion_of_reward(cryptonote::old::STAKING_PORTIONS, oxen::COIN);
    ASSERT_EQ(2 * reward_a, reward_b);
  }
}

TEST(service_nodes, mainnet_unlock_dereg_periods)
{
  ASSERT_EQ(service_nodes::staking_num_lock_blocks(cryptonote::network_type::MAINNET), 30 * 720);
  constexpr auto& conf = get_config(cryptonote::network_type::MAINNET);
  static_assert(conf.BLOCKS_IN(conf.UNLOCK_DURATION) == 15 * 720);
  static_assert(conf.BLOCKS_IN(conf.DEREGISTRATION_LOCK_DURATION) == 30 * 720);
}

// A handshake bitset's signature must sign the same bytes on every node of a round.  Nodes from
// before pulse::bitset_t was widened to 32 bits (such as 11.6.1) sign the bitset as 16 little-endian
// bits, followed by the top block hash, the 16-bit quorum position and the round; so for rounds
// before HF23 that is what has to be signed and checked, and only from HF23 on the 32-bit bitset.
// The expected hashes are built here byte by byte, rather than with the code under test.
TEST(pulse, handshake_bitset_signature_hash)
{
  crypto::hash top_hash;
  for (size_t i = 0; i < top_hash.size(); i++)
    top_hash.data()[i] = static_cast<unsigned char>(i * 7 + 1);
  pulse::message msg{};
  msg.type = pulse::message_type::handshake_bitset;
  msg.quorum_position = 0x0305;
  msg.round = 2;
  msg.payload = pulse::bitset_t{0x07fb};

  auto blake2b = [](const std::vector<unsigned char>& bytes) {
    crypto::hash h;
    crypto_generichash(h.data(), h.size(), bytes.data(), bytes.size(), nullptr, 0);
    return h;
  };
  auto expected = [&](size_t bitset_width) {
    std::vector<unsigned char> bytes;
    for (size_t i = 0; i < bitset_width; i++)
      bytes.push_back((0x07fb >> (8 * i)) & 0xff);
    bytes.insert(bytes.end(), top_hash.data(), top_hash.data() + top_hash.size());
    bytes.push_back(0x05);
    bytes.push_back(0x03);
    bytes.push_back(2);
    return blake2b(bytes);
  };

  EXPECT_EQ(pulse::msg_signature_hash(cryptonote::hf::hf21_eth, top_hash, msg), expected(2));
  EXPECT_EQ(pulse::msg_signature_hash(cryptonote::hf::hf22_eth_fixup, top_hash, msg), expected(2));
  EXPECT_EQ(pulse::msg_signature_hash(cryptonote::hf::hf23_larger_pulse, top_hash, msg), expected(4));
  EXPECT_NE(expected(2), expected(4));

  // Other messages are signed the same whatever the hard fork.
  msg.type = pulse::message_type::handshake;
  msg.payload = std::monostate{};
  EXPECT_EQ(
      pulse::msg_signature_hash(cryptonote::hf::hf22_eth_fixup, top_hash, msg),
      pulse::msg_signature_hash(cryptonote::hf::hf23_larger_pulse, top_hash, msg));
}

// A block already known to be valid (one in the compiled-in hash list) can have the checks of its
// pulse signatures themselves skipped, but not those of how many there are and who they're from.
TEST(service_nodes, pulse_signatures_check_can_be_skipped)
{
  constexpr auto hf = cryptonote::hf::hf16_pulse;
  constexpr size_t active_nodes = 100;
  const size_t n_validators = service_nodes::PULSE_QUORUM_NUM_VALIDATORS(hf, active_nodes);
  const size_t n_sigs = service_nodes::PULSE_BLOCK_REQUIRED_SIGNATURES(hf, n_validators);

  service_nodes::quorum quorum;
  std::vector<crypto::secret_key> keys(n_validators);
  quorum.validators.resize(n_validators);
  for (size_t i = 0; i < n_validators; i++)
    crypto::generate_keys(quorum.validators[i], keys[i]);

  crypto::hash hash{};
  hash.data_[0] = 1;
  cryptonote::block block{};
  block.major_version = hf;
  for (size_t i = 0; i < n_sigs; i++) {
    block.pulse.validator_bitset |= pulse::bitset_t{1} << i;
    block.signatures.emplace_back(
        i, crypto::generate_signature(hash, quorum.validators[i], keys[i]));
  }

  auto verify = [&](bool check_signatures) {
    return service_nodes::verify_pulse_signatures(
        quorum, hf, 1000, hash, block.signatures, block, active_nodes, check_signatures);
  };
  EXPECT_TRUE(verify(true));
  EXPECT_TRUE(verify(false));

  // A wrong signature only gets caught when the signatures are checked
  crypto::hash other = hash;
  other.data_[0] = 2;
  block.signatures[3].signature = crypto::generate_signature(other, quorum.validators[3], keys[3]);
  EXPECT_FALSE(verify(true));
  EXPECT_TRUE(verify(false));

  // A signature from a validator not participating in the round is wrong either way
  block.pulse.validator_bitset &= ~(pulse::bitset_t{1} << 3);
  EXPECT_FALSE(verify(false));
  block.pulse.validator_bitset |= pulse::bitset_t{1} << 3;

  // So is a missing signature
  block.signatures.pop_back();
  EXPECT_FALSE(verify(false));
}

// The service node list stores quorums-only states built from a fresh state_t given only the
// quorums and height, so the block leader they serialize must come from the state_t's own
// initialisation rather than whatever memory it was constructed in.
TEST(service_nodes, quorums_only_state_has_null_block_leader)
{
  using state_t = service_nodes::service_node_list::state_t;

  // Written through volatile so that the poison isn't treated as a dead store to storage whose
  // object lifetime hasn't begun yet (GCC's -flifetime-dse can drop a plain memset here).
  alignas(state_t) unsigned char storage[sizeof(state_t)];
  volatile unsigned char* poison = storage;
  for (size_t i = 0; i < sizeof(storage); i++)
    poison[i] = 0xAA;

  service_nodes::quorum_manager quorums;
  quorums.pulse = std::make_shared<service_nodes::quorum>();

  auto* state = new (storage) state_t{nullptr};
  state->only_loaded_quorums = true;
  state->quorums = quorums;
  state->height = 1234;

  EXPECT_EQ(state->block_leader, crypto::null<crypto::public_key>);

  state->~state_t();
}

// Every network leaves L2_MAX_PRODUCER_LAG_BLOCKS at its default of twice L2_TRACKER_SAFE_BLOCKS.
static_assert(std::ranges::all_of(cryptonote::ALL_NETWORKS, [](auto net) {
  const auto& config = cryptonote::get_config(net);
  return config.L2_MAX_PRODUCER_LAG_BLOCKS == 2 * config.L2_TRACKER_SAFE_BLOCKS;
}));
static_assert(cryptonote::config::mainnet::config.L2_MAX_PRODUCER_LAG_BLOCKS == 560);
static_assert(cryptonote::config::localdev::config.L2_MAX_PRODUCER_LAG_BLOCKS == 2);

namespace {
// A block at L2 height 1000 checked by a validator synced to 1010 with a safe height of 1005, a
// maximum lag of 10 (so l2_heights 995 to 1010 are in bounds), a slot rate of 500 and an allowed
// l2_reward range of [400, 600].
pulse::l2_reward_check l2_check_base() {
  return {
      .block_l2_height = 1000,
      .block_l2_reward = 500,
      .synced_height = 1010,
      .safe_height = 1005,
      .max_lag = 10,
      .rate = 500,
      .min_reward = 400,
      .max_reward = 600,
  };
}
using l2_outcome = pulse::l2_reward_verdict::outcome;
}  // namespace

TEST(pulse, l2_reward_check_heights)
{
  auto c = l2_check_base();
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::accept);

  // Above our synced height
  c.block_l2_height = 1011;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::above_synced);
  c.block_l2_height = 1010;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::accept);

  // Exactly at the lag bound, and one block past it
  c.block_l2_height = 995;
  auto v = pulse::check_l2_reward(c);
  EXPECT_EQ(v.result, l2_outcome::accept);
  EXPECT_EQ(v.min_l2_height, 995);
  c.block_l2_height = 994;
  v = pulse::check_l2_reward(c);
  EXPECT_EQ(v.result, l2_outcome::too_far_behind);
  EXPECT_EQ(v.min_l2_height, 995);

  // A safe height below the lag (e.g. a tracker that hasn't got a height yet) bounds nothing
  // rather than underflowing
  c.safe_height = 3;
  c.block_l2_height = 0;
  v = pulse::check_l2_reward(c);
  EXPECT_EQ(v.result, l2_outcome::accept);
  EXPECT_EQ(v.min_l2_height, 0);
  c.safe_height = 10;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::accept);
  c.safe_height = 11;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::too_far_behind);

  // The height bounds are checked before the reward
  c = l2_check_base();
  c.block_l2_height = 2000;
  c.rate = std::nullopt;
  c.block_l2_reward = 1;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::above_synced);
}

// From HF23 only the l2_height is checked: the reward fields are ignored.
TEST(pulse, l2_height_check_alone)
{
  auto c = l2_check_base();
  c.rate = std::nullopt;
  c.block_l2_reward = 1;
  EXPECT_EQ(pulse::check_l2_height(c).result, l2_outcome::accept);
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::rate_unknown);
  c.block_l2_height = 1011;
  EXPECT_EQ(pulse::check_l2_height(c).result, l2_outcome::above_synced);
  c.block_l2_height = 994;
  EXPECT_EQ(pulse::check_l2_height(c).result, l2_outcome::too_far_behind);
}

TEST(pulse, l2_reward_check_reward)
{
  auto c = l2_check_base();
  auto v = pulse::check_l2_reward(c);
  EXPECT_EQ(v.result, l2_outcome::accept);
  EXPECT_EQ(v.expected, 500);

  c.block_l2_reward = 501;
  v = pulse::check_l2_reward(c);
  EXPECT_EQ(v.result, l2_outcome::mismatch);
  EXPECT_EQ(v.expected, 500);
  c.block_l2_reward = 499;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::mismatch);

  // A rate below the range is clamped up to its minimum...
  c.rate = 100;
  c.block_l2_reward = 400;
  v = pulse::check_l2_reward(c);
  EXPECT_EQ(v.result, l2_outcome::accept);
  EXPECT_EQ(v.expected, 400);
  c.block_l2_reward = 100;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::mismatch);

  // ... and one above it down to its maximum
  c.rate = 900;
  c.block_l2_reward = 600;
  v = pulse::check_l2_reward(c);
  EXPECT_EQ(v.result, l2_outcome::accept);
  EXPECT_EQ(v.expected, 600);
  c.block_l2_reward = 900;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::mismatch);

  // No rate for the block's slot
  c = l2_check_base();
  c.rate = std::nullopt;
  EXPECT_EQ(pulse::check_l2_reward(c).result, l2_outcome::rate_unknown);
}

TEST(service_nodes, outdated_proof_component)
{
  using service_nodes::outdated_proof_component;
  using service_nodes::proof_component;
  const service_nodes::proof_version min{
      {cryptonote::hf::hf21_eth, 0}, {11, 0, 0}, {0, 9, 14}, {2, 12, 0}, {1, 1, 0}};
  const auto& mainnet = cryptonote::get_config(cryptonote::network_type::MAINNET);
  const auto& localdev = cryptonote::get_config(cryptonote::network_type::LOCALDEV);
  ASSERT_TRUE(mainnet.HAVE_LOKINET && mainnet.HAVE_STORAGE_SERVER && mainnet.HAVE_SESSION_ROUTER);
  ASSERT_FALSE(localdev.HAVE_LOKINET || localdev.HAVE_STORAGE_SERVER || localdev.HAVE_SESSION_ROUTER);

  const std::array<uint16_t, 3> lokinet{0, 9, 14}, storage{2, 12, 0};

  // On a network with a session router, its version is checked: one below the minimum is
  // rejected even when the storage server version is fine, and one at or above it accepted.
  EXPECT_EQ(outdated_proof_component(min, lokinet, storage, {1, 0, 9}, mainnet), proof_component::session_router);
  EXPECT_EQ(outdated_proof_component(min, lokinet, storage, {0, 0, 0}, mainnet), proof_component::session_router);
  EXPECT_EQ(outdated_proof_component(min, lokinet, storage, {1, 1, 0}, mainnet), proof_component::none);
  EXPECT_EQ(outdated_proof_component(min, lokinet, storage, {1, 2, 0}, mainnet), proof_component::none);

  // The other two components, in order
  EXPECT_EQ(outdated_proof_component(min, {0, 9, 13}, storage, {1, 1, 0}, mainnet), proof_component::lokinet);
  EXPECT_EQ(outdated_proof_component(min, lokinet, {2, 11, 9}, {1, 1, 0}, mainnet), proof_component::storage_server);
  EXPECT_EQ(outdated_proof_component(min, {0, 9, 13}, {2, 11, 9}, {1, 0, 0}, mainnet), proof_component::lokinet);
  EXPECT_EQ(outdated_proof_component(min, lokinet, {2, 11, 9}, {1, 0, 0}, mainnet), proof_component::storage_server);

  // A network without these components ignores their versions
  EXPECT_EQ(outdated_proof_component(min, lokinet, storage, {0, 0, 0}, localdev), proof_component::none);
  EXPECT_EQ(outdated_proof_component(min, {0, 0, 0}, {0, 0, 0}, {0, 0, 0}, localdev), proof_component::none);
}

TEST(service_nodes, reward_token_addresses)
{
  for (auto net : cryptonote::ALL_NETWORKS) {
    const auto& config = cryptonote::get_config(net);
    eth::address sesh, fold;
    EXPECT_TRUE(tools::try_load_from_hex_guts(config.ETHEREUM_SESH_TOKEN, sesh)) << config.ETHEREUM_SESH_TOKEN;
    EXPECT_TRUE(tools::try_load_from_hex_guts(config.ETHEREUM_FOLD_TOKEN, fold)) << config.ETHEREUM_FOLD_TOKEN;
    EXPECT_NE(sesh, fold) << cryptonote::network_type_to_string(net);
  }
  const auto& mainnet = cryptonote::get_config(cryptonote::network_type::MAINNET);
  const auto& fakechain = cryptonote::get_config(cryptonote::network_type::FAKECHAIN);
  EXPECT_EQ(fakechain.ETHEREUM_SESH_TOKEN, mainnet.ETHEREUM_SESH_TOKEN);
  EXPECT_EQ(fakechain.ETHEREUM_FOLD_TOKEN, mainnet.ETHEREUM_FOLD_TOKEN);
}

TEST(service_nodes, find_public_key_by_x25519)
{
  using service_nodes::service_node_list;

  // Generates SN pubkeys until there is one with each value of the sign bit
  auto new_pubkey = [](bool sign_bit) {
    crypto::public_key pk;
    crypto::ed25519_secret_key sk;
    do
      crypto_sign_ed25519_keypair(pk.data(), sk.data());
    while (bool(pk[31] & 0x80) != sign_bit);
    return pk;
  };

  service_node_list::state_t state{nullptr};
  const crypto::public_key registered[] = {new_pubkey(false), new_pubkey(true)};
  const crypto::public_key removed[] = {new_pubkey(false), new_pubkey(true)};
  for (const auto& pk : registered)
    state.service_nodes_infos[pk] = std::make_shared<service_nodes::service_node_info>();
  for (const auto& pk : removed)
    state.recently_removed_nodes.push_back(
        service_nodes::service_node_list::recently_removed_node{.service_node_pubkey = pk});

  for (const auto& pk : registered)
    EXPECT_EQ(state.find_public_key(service_nodes::snpk_to_xpk(pk)), pk);
  for (const auto& pk : removed)
    EXPECT_EQ(state.find_public_key(service_nodes::snpk_to_xpk(pk)), pk);

  const auto unknown = new_pubkey(true);
  EXPECT_EQ(state.find_public_key(service_nodes::snpk_to_xpk(unknown)), crypto::null<crypto::public_key>);
}
