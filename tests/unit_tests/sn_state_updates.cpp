#include <gtest/gtest.h>

#include "common/uint128_format.h"
#include "cryptonote_core/operator_fee.h"
#include "sn_state_driver.h"

namespace {

using oxen::uint128;
using rates = std::vector<uint128>;
using service_nodes::fee_basis_points;
using service_nodes::fee_portions;
using test::sn_state_driver;

constexpr uint64_t HF23_HEIGHT = 60;
constexpr uint64_t P = cryptonote::old::STAKING_PORTIONS;

// Portions fees of every kind: whole basis points as registrations stored them, raw portions, 0
// and 100%.
uint64_t fee_of(size_t i) {
    switch (i % 4) {
        case 0: return service_nodes::to_portions(fee_basis_points{i * 37 % 10'001}).portions;
        case 1: return P / 7 * (i % 7);
        case 2: return 0;
        default: return P;
    }
}

sn_state_driver driver(size_t nodes = 30) {
    return sn_state_driver{
            HF23_HEIGHT, nodes, [](service_nodes::service_node_info& info, size_t i) {
                info.fee = fee_portions{fee_of(i)};
            }};
}

// The first HF23 block converts every node's fee to the nearest basis points and carries every
// currency's rate, SESH's and FOLD's both 0 (so paying nothing); the state before it, which a pop
// or a reorg goes back to, keeps every node's fee in portions.
TEST(sn_state_updates, fork_crossing) {
    auto d = driver();
    d.add_until(HF23_HEIGHT - 1);
    // Pulse quorums are built from the stored blocks' entropy: 11 validators before HF23
    ASSERT_TRUE(d.state.quorums.pulse);
    EXPECT_EQ(d.state.quorums.pulse->validators.size(), 11);
    for (const auto& [pk, info] : d.state.service_nodes_infos)
        EXPECT_TRUE(std::holds_alternative<fee_portions>(info->fee));
    std::map<crypto::public_key, uint64_t> portions;
    for (size_t i = 0; i < d.nodes.size(); i++)
        portions[d.nodes[i]] = fee_of(i);

    const auto before = d.state;
    auto b = d.next_block();
    EXPECT_EQ(b.l2_rates, (rates{0u, 0u}));
    auto result = d.add(b);
    ASSERT_EQ(d.state.height, HF23_HEIGHT);
    EXPECT_EQ(d.state.service_nodes_infos.size(), d.nodes.size());
    for (const auto& [pk, info] : d.state.service_nodes_infos) {
        ASSERT_TRUE(std::holds_alternative<fee_basis_points>(info->fee));
        EXPECT_EQ(
                std::get<fee_basis_points>(info->fee),
                service_nodes::to_basis_points(fee_portions{portions.at(pk)}));
    }
    EXPECT_EQ(result.payouts, (rates{0u, 0u}));
    EXPECT_EQ(result.payable_nodes.size(), d.nodes.size());
    ASSERT_TRUE(d.state.quorums.pulse);
    EXPECT_EQ(
            d.state.quorums.pulse->validators.size(),
            service_nodes::PULSE_QUORUM_NUM_VALIDATORS(
                    cryptonote::hf::hf23_fold, d.nodes.size()));

    ASSERT_EQ(before.service_nodes_infos.size(), d.nodes.size());
    for (const auto& [pk, info] : before.service_nodes_infos) {
        ASSERT_TRUE(std::holds_alternative<fee_portions>(info->fee));
        EXPECT_EQ(std::get<fee_portions>(info->fee).portions, portions.at(pk));
        EXPECT_FALSE(info->staking_token);
    }
}

// A state from before HF23, written by this version (at the newest record format) and loaded again,
// still has every node's fee in portions, and serializes to the same bytes.
TEST(sn_state_updates, pre_hf23_round_trip) {
    auto d = driver();
    d.add_until(HF23_HEIGHT - 1);

    const auto blob = service_nodes::serialize_state(d.state);
    service_nodes::service_node_list::state_t loaded{nullptr};
    service_nodes::deserialize_state(blob, loaded);
    ASSERT_EQ(loaded.service_nodes_infos.size(), d.nodes.size());
    for (size_t i = 0; i < d.nodes.size(); i++) {
        const auto& info = *loaded.service_nodes_infos.at(d.nodes[i]);
        EXPECT_EQ(info.version, service_nodes::service_node_info::version_t::v9_fee_kind_staking_token_bls381);
        ASSERT_TRUE(std::holds_alternative<fee_portions>(info.fee));
        EXPECT_EQ(std::get<fee_portions>(info.fee).portions, fee_of(i));
        EXPECT_FALSE(info.staking_token);
    }
    EXPECT_EQ(service_nodes::serialize_state(loaded), blob);
}

// With no pool rate votes yet, every HF23 block carries both rates at 0 and pays nothing from the
// pool; any other rates (or number of them) fail the block before the update, as does a rate vote
// bit in it, leaving the state as it was.
TEST(sn_state_updates, header_rates) {
    auto d = driver();
    d.add_until(HF23_HEIGHT - 1);
    for (size_t i = 0; i < 20; i++) {
        auto b = d.next_block();
        EXPECT_EQ(b.l2_rates, (rates{0u, 0u}));
        EXPECT_EQ(d.add(b).payouts, (rates{0u, 0u}));
    }

    const auto before = service_nodes::serialize_state(d.state);
    const auto height = d.state.height;
    for (const auto& bad : {rates{1u, 0u}, rates{0u, 1u}, rates{0u}, rates{0u, 0u, 0u}, rates{}}) {
        auto b = d.next_block();
        b.l2_rates = bad;
        EXPECT_THROW(d.add(b), std::runtime_error);
        EXPECT_EQ(d.state.height, height);
        EXPECT_EQ(service_nodes::serialize_state(d.state), before);
    }
    auto b = d.next_block();
    b.l2_rate_votes = {true};
    EXPECT_THROW(d.add(b), std::runtime_error);
    EXPECT_EQ(service_nodes::serialize_state(d.state), before);
}

// An HF23 state serialized and loaded again is the same state: it serializes to the same bytes and
// goes on to process the same blocks the same way.
TEST(sn_state_updates, round_trip) {
    auto d = driver();
    d.add_until(HF23_HEIGHT + 3);

    const auto blob = service_nodes::serialize_state(d.state);
    service_nodes::service_node_list::state_t loaded{nullptr};
    service_nodes::deserialize_state(blob, loaded);
    EXPECT_EQ(service_nodes::serialize_state(loaded), blob);

    for (int i = 0; i < 5; i++) {
        auto b = d.next_block();
        auto from_loaded = d.add_to(loaded, b);
        auto from_original = d.add(b);
        EXPECT_EQ(from_loaded.payable_nodes.size(), from_original.payable_nodes.size());
        EXPECT_EQ(service_nodes::serialize_state(loaded), service_nodes::serialize_state(d.state));
    }
}

}  // namespace
