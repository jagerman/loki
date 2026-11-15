// The service node keys given to OxenMQ: at which hard forks they are given, and the nodes that join
// and leave the SN list state, by which OxenMQ's set is kept up to date.

#include <gtest/gtest.h>
#include <sodium/crypto_sign_ed25519.h>

#include <algorithm>

#include "cryptonote_core/service_node_list.h"
#include "cryptonote_core/service_node_rules.h"
#include "sn_state_driver.h"

namespace {

using cryptonote::hf;
using cryptonote::network_type;
using service_nodes::membership_changes;
using service_nodes::service_node_list;
using test::sn_state_driver;

TEST(oxenmq_sn_keys, given_at_hard_forks) {
    for (auto net :
         {network_type::MAINNET,
          network_type::TESTNET,
          network_type::DEVNET,
          network_type::STAGENET,
          network_type::LOCALDEV,
          network_type::FAKECHAIN}) {
        for (auto v = static_cast<uint8_t>(hf::hf7);
             v <= static_cast<uint8_t>(cryptonote::hf_max);
             v++) {
            const auto h = static_cast<hf>(v);
            const bool expected = net != network_type::MAINNET || h >= hf::hf21_eth;
            EXPECT_EQ(service_nodes::sn_keys_for_oxenmq(net, h), expected)
                    << "network " << static_cast<int>(net) << ", hf " << static_cast<int>(v);
        }
    }
}

// A properly signed registration of a new node key, by one contributor staking `amount`
eth::event::NewServiceNodeV2 registration(uint8_t id, uint64_t amount) {
    eth::event::NewServiceNodeV2 reg{1, 100};
    unsigned char sk[crypto_sign_ed25519_SECRETKEYBYTES];
    crypto_sign_ed25519_keypair(reg.sn_pubkey.data(), sk);
    reg.bls_pubkey.data_[0] = 0x80 | id;
    reg.fee = 500;
    auto& c = reg.contributors.emplace_back();
    c.address.data_[0] = 0x40 + id;
    c.beneficiary = c.address;
    c.amount = amount;
    service_nodes::registration_details details{};
    details.service_node_pubkey = reg.sn_pubkey;
    details.bls_pubkey = reg.bls_pubkey;
    const auto msg = service_nodes::get_eth_registration_message_for_signing(details);
    crypto_sign_ed25519_detached(reg.ed_signature.data(), nullptr, msg.data(), msg.size(), sk);
    return reg;
}

service_node_list::state_t::confirm_metadata confirm(uint64_t height) {
    return {.nettype = network_type::LOCALDEV,
            .hf_version = hf::hf22_eth_fixup,
            .height = height,
            .confirmed_height = height,
            .vote_index = 0,
            .tx_index = 0,
            .my_keys = nullptr};
}

std::vector<crypto::public_key> keys(std::initializer_list<crypto::public_key> pks) {
    return pks;
}

// Nodes join when they are registered, and leave only when they are finally gone: a deregistered
// node stays (among the recently removed nodes) until its exit is processed, while a purge removes
// it at once.
TEST(oxenmq_sn_keys, membership_changes) {
    sn_state_driver d{60, 15};
    auto& state = d.state;

    // A block that registers and removes nothing changes nothing
    auto empty = d.add(d.next_block());
    EXPECT_TRUE(empty.membership.joined.empty());
    EXPECT_TRUE(empty.membership.left.empty());

    const auto requirement = state.get_staking_requirement(network_type::LOCALDEV);
    const auto reg = registration(1, requirement);
    auto changes = state.track_membership(
            [&] { ASSERT_TRUE(state.process_confirmed_event(reg, confirm(state.height)).success); });
    EXPECT_EQ(changes.joined, keys({reg.sn_pubkey}));
    EXPECT_TRUE(changes.left.empty());

    // Node 0 has a null BLS key, which would purge it on deregistration
    const auto dereg = d.nodes[1];
    const auto dereg_bls = state.service_nodes_infos.at(dereg)->bls_public_key;
    changes = state.track_membership([&] {
        state.erase_info(
                state.service_nodes_infos.find(dereg),
                service_node_list::recently_removed_node::type_t::deregister);
    });
    EXPECT_TRUE(changes.joined.empty());
    EXPECT_TRUE(changes.left.empty());
    EXPECT_TRUE(state.is_member(dereg));

    eth::event::ServiceNodeExit exit_event{1, 101};
    exit_event.bls_pubkey = dereg_bls;
    exit_event.returned_amount = sn_state_driver::REQUIREMENT;
    changes = state.track_membership(
            [&] { ASSERT_TRUE(state.process_confirmed_event(exit_event, confirm(state.height)).success); });
    EXPECT_TRUE(changes.joined.empty());
    EXPECT_EQ(changes.left, keys({dereg}));
    EXPECT_FALSE(state.is_member(dereg));

    const auto purged = d.nodes[2];
    eth::event::ServiceNodePurge purge{1, 102};
    purge.bls_pubkey = state.service_nodes_infos.at(purged)->bls_public_key;
    // (insert_info only maps BLS keys with an SN list)
    state.bls_map[purge.bls_pubkey] = purged;
    changes = state.track_membership([&] {
        ASSERT_TRUE(state.process_confirmed_event(purge, confirm(state.height)).success);
    });
    EXPECT_TRUE(changes.joined.empty());
    EXPECT_EQ(changes.left, keys({purged}));

    // A node that joins and leaves within the same changes is neither
    const auto brief = registration(2, requirement);
    changes = state.track_membership([&] {
        ASSERT_TRUE(state.process_confirmed_event(brief, confirm(state.height)).success);
        state.erase_info(
                state.service_nodes_infos.find(brief.sn_pubkey),
                service_node_list::recently_removed_node::type_t::purged);
    });
    EXPECT_TRUE(changes.joined.empty());
    EXPECT_TRUE(changes.left.empty());
}

// The tracking is the tracked state's alone: a copy of the state made while it is tracked, or a state
// assigned from it, isn't tracked, and changes to it are recorded nowhere.
TEST(oxenmq_sn_keys, copies_are_not_tracked) {
    sn_state_driver d{60, 15};
    auto& state = d.state;
    const auto requirement = state.get_staking_requirement(network_type::LOCALDEV);
    const auto in_copy = registration(3, requirement);
    const auto in_assigned = registration(4, requirement);

    EXPECT_FALSE(state.tracking_membership());
    service_node_list::state_t assigned{nullptr};
    auto changes = state.track_membership([&] {
        EXPECT_TRUE(state.tracking_membership());
        auto copy = state;
        EXPECT_FALSE(copy.tracking_membership());
        ASSERT_TRUE(copy.process_confirmed_event(in_copy, confirm(copy.height)).success);
        copy.erase_info(
                copy.service_nodes_infos.find(d.nodes[3]),
                service_node_list::recently_removed_node::type_t::purged);

        assigned = state;
        EXPECT_FALSE(assigned.tracking_membership());
        ASSERT_TRUE(assigned.process_confirmed_event(in_assigned, confirm(assigned.height)).success);
        EXPECT_TRUE(state.tracking_membership());
    });
    EXPECT_TRUE(changes.joined.empty());
    EXPECT_TRUE(changes.left.empty());
    EXPECT_FALSE(state.tracking_membership());
    EXPECT_FALSE(assigned.tracking_membership());
}

}  // namespace
