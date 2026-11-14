// Registrations staked in the new token (NewServiceNodeV3, from HF23), and the staking token each
// node's record carries from HF23.

#include <gtest/gtest.h>
#include <sodium/crypto_sign_ed25519.h>

#include <compare>
#include <concepts>
#include <cstring>
#include <variant>

#include "common/guts.h"
#include "cryptonote_core/ethereum_transactions.h"
#include "cryptonote_core/service_node_list.h"
#include "l2_tracker/l2_tracker.h"
#include "l2_tracker/l2_tracker_proxy.h"
#include "serialization/binary_utils.h"

namespace {

using cryptonote::hf;
using eth::event::NewServiceNodeBase;
using eth::event::NewServiceNodeV2;
using eth::event::NewServiceNodeV3;
using service_nodes::service_node_list;

constexpr auto HF22 = hf::hf22_eth_fixup;
constexpr auto HF23 = hf::hf23_larger_pulse;
// Not FAKECHAIN, whose registrations still go through the stake rules of before the contract's
constexpr auto NET = cryptonote::network_type::LOCALDEV;

eth::address token(std::string_view hex) {
    return tools::make_from_hex_guts<eth::address>(hex);
}

// A registration whose only contributor stakes `amount`, properly signed by a new node key
template <std::derived_from<NewServiceNodeBase> Event>
Event registration(const oxen::uint128& amount, uint8_t id) {
    Event reg{1, 100};
    unsigned char sk[crypto_sign_ed25519_SECRETKEYBYTES];
    crypto_sign_ed25519_keypair(reg.sn_pubkey.data(), sk);
    reg.bls_pubkey.data_[0] = id;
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

service_node_list::state_t::confirm_metadata confirm(hf hf_version) {
    return {.nettype = NET,
            .hf_version = hf_version,
            .height = 90,
            .confirmed_height = 100,
            .vote_index = 0,
            .tx_index = 0,
            .my_keys = nullptr};
}

// V2 and V3 registrations compare within their own kind, by every field
TEST(stake_currency, registrations_compare_within_their_kind) {
    static_assert(!std::three_way_comparable_with<NewServiceNodeV2, NewServiceNodeV3>);
    static_assert(!std::equality_comparable_with<NewServiceNodeV2, NewServiceNodeV3>);
    auto a = registration<NewServiceNodeV2>(1000u, 1);
    auto b = a;
    EXPECT_TRUE(a == b);
    b.contributors[0].amount += 1u;
    EXPECT_FALSE(a == b);
    EXPECT_TRUE(a < b);
    auto c = a;
    c.fee += 1;
    EXPECT_FALSE(a == c);
}

// A V3 registration is a transaction type of its own, only valid from HF23
TEST(stake_currency, new_token_registration_txs_from_hf23) {
    static_assert(
            cryptonote::transaction::get_max_type_for_hf(HF22) <
            cryptonote::txtype::ethereum_new_service_node_v3);
    static_assert(
            cryptonote::transaction::get_max_type_for_hf(HF23) ==
            cryptonote::txtype::ethereum_new_service_node_v3);
    const auto reg = registration<NewServiceNodeV3>(1000u, 1);
    const auto tx = eth::make_event_tx(HF23, reg);
    EXPECT_EQ(tx.type, cryptonote::txtype::ethereum_new_service_node_v3);
    std::string reason;
    EXPECT_TRUE(eth::validate_event_tx(tx.type, HF23, tx, &reason)) << reason;
    EXPECT_FALSE(eth::validate_event_tx(tx.type, HF22, tx, &reason));
    EXPECT_NE(reason.find("new token"), std::string::npos) << reason;

    auto event = eth::extract_event(tx);
    ASSERT_TRUE(std::holds_alternative<NewServiceNodeV3>(event));
    EXPECT_TRUE(std::get<NewServiceNodeV3>(event) == reg);
    // The same registration as V2 is a different transaction
    NewServiceNodeV2 as_v2;
    static_cast<NewServiceNodeBase&>(as_v2) = reg;
    const auto tx2 = eth::make_event_tx(HF23, as_v2);
    EXPECT_NE(cryptonote::get_transaction_hash(tx), cryptonote::get_transaction_hash(tx2));
}

TEST(stake_currency, registration_records_its_staking_token) {
    const auto& netconf = cryptonote::get_config(NET);
    const auto sesh = token(netconf.ETHEREUM_SESH_TOKEN);
    const auto fold = token(netconf.ETHEREUM_FOLD_TOKEN);
    const oxen::uint128 fold_stake = oxen::uint128{25'000u} * 1'000'000'000'000'000'000u;

    service_node_list::state_t state{nullptr};
    const auto v2 = registration<NewServiceNodeV2>(25'000'000'000'000u, 1);
    const auto v3 = registration<NewServiceNodeV3>(fold_stake, 2);
    ASSERT_TRUE(state.process_confirmed_event(v2, confirm(HF23)).success);
    ASSERT_TRUE(state.process_confirmed_event(v3, confirm(HF23)).success);
    const auto& info2 = *state.service_nodes_infos.at(v2.sn_pubkey);
    const auto& info3 = *state.service_nodes_infos.at(v3.sn_pubkey);
    EXPECT_EQ(info2.staking_token, sesh);
    EXPECT_EQ(info3.staking_token, fold);
    EXPECT_EQ(info3.staking_requirement, fold_stake);

    for (const auto* info : {&info2, &info3}) {
        auto copy = *info;
        service_nodes::service_node_info loaded;
        serialization::parse_binary(serialization::dump_binary(copy), loaded);
        EXPECT_EQ(loaded.version, service_nodes::service_node_info::version_t::v9_hf23);
        EXPECT_EQ(loaded.staking_token, info->staking_token);
        // A new record is made at v8 and, with its fee in basis points, written at v9
        copy.version = loaded.version;
        EXPECT_TRUE(loaded == copy);
    }
}

// A purged node's stakes are returned in its own currency
TEST(stake_currency, purge_stakes_carry_the_staking_token) {
    const auto fold = token(cryptonote::get_config(NET).ETHEREUM_FOLD_TOKEN);
    service_node_list::state_t state{nullptr};
    const auto v3 = registration<NewServiceNodeV3>(1000u, 5);
    ASSERT_TRUE(state.process_confirmed_event(v3, confirm(HF23)).success);
    // (insert_info only maps BLS keys with an SN list)
    state.bls_map[v3.bls_pubkey] = v3.sn_pubkey;
    eth::event::ServiceNodePurge purge{1, 101};
    purge.bls_pubkey = v3.bls_pubkey;
    auto result = state.process_confirmed_event(purge, confirm(HF23));
    ASSERT_TRUE(result.success);
    ASSERT_EQ(result.exit_stakes.size(), 1u);
    EXPECT_EQ(result.exit_stakes[0].staking_token, fold);
    EXPECT_EQ(result.exit_stakes[0].amount, 1000u);
}

// Before HF23 a V2 registration's record has no staking token (it is SESH by definition), and a V3
// registration isn't valid
TEST(stake_currency, before_hf23) {
    service_node_list::state_t state{nullptr};
    const auto requirement = state.get_staking_requirement(NET);
    const auto v2 = registration<NewServiceNodeV2>(requirement, 1);
    ASSERT_TRUE(state.process_confirmed_event(v2, confirm(HF22)).success);
    const auto& info2 = *state.service_nodes_infos.at(v2.sn_pubkey);
    EXPECT_FALSE(info2.staking_token);
    EXPECT_TRUE(std::holds_alternative<service_nodes::fee_portions>(info2.fee));

    const auto v3 = registration<NewServiceNodeV3>(requirement, 2);
    EXPECT_FALSE(state.process_confirmed_event(v3, confirm(HF22)).success);
    EXPECT_FALSE(state.service_nodes_infos.count(v3.sn_pubkey));
}

// The L2 tracker's state carries recent V3 registrations from version 3, and leaves them out for a
// requester of an older version
TEST(stake_currency, l2_state_new_token_registrations) {
    eth::L2State state;
    state.chain_id = 1;
    state.rewards_contract = "0x1234";
    auto v3 = registration<NewServiceNodeV3>(1000u, 3);
    state.recent_regs_v3.add(NewServiceNodeV3{v3}, 77);
    state.recent_regs.add(registration<NewServiceNodeV2>(1000u, 4), 78);

    eth::L2State loaded;
    serialization::parse_binary(serialization::dump_binary(state), loaded);
    EXPECT_EQ(loaded.version, 3);
    EXPECT_TRUE(loaded.recent_regs_v3.contains(v3));

    state.version = 2;
    eth::L2State old;
    serialization::parse_binary(serialization::dump_binary(state), old);
    EXPECT_EQ(old.version, 2);
    EXPECT_FALSE(old.recent_regs_v3.contains(v3));
}

}  // namespace
