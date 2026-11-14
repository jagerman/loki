// The stake amounts that are 128-bit from HF23 (contributions, the staking requirement and its
// totals, returned stakes): their serialization, and the L2 log decoder's limits; and the decoding
// of a registration in the new token (NewServiceNodeV3), which has the same fields.

#include <gtest/gtest.h>
#include <oxenc/hex.h>

#include <cstring>
#include <string>
#include <string_view>
#include <variant>

#include "common/uint128_format.h"
#include "cryptonote_core/service_node_list.h"
#include "ethyl/logs.hpp"
#include "l2_tracker/contracts.h"
#include "l2_tracker/rewards_contract.h"
#include "serialization/binary_utils.h"

namespace {

using oxen::uint128;

// Sample records with 64-bit amounts (several needing all 10 varint bytes).
service_nodes::service_node_info sample_info(bool basis_points) {
    service_nodes::service_node_info info;
    info.registration_height = 1'234'567;
    info.registration_hf_version = cryptonote::hf::hf21_eth;
    auto& c = info.contributors.emplace_back();
    c.amount = 0xFFFF'FFFF'FFFF'FFFFULL;
    c.reserved = 0x8000'0000'0000'0005ULL;
    c.ethereum_address.data_[0] = 0xaa;
    c.ethereum_beneficiary = c.ethereum_address;
    auto& c2 = info.contributors.emplace_back();
    c2.amount = 127;
    c2.reserved = 128;
    c2.ethereum_address.data_[19] = 7;
    c2.ethereum_beneficiary.data_[19] = 8;
    info.total_contributed = 0xFFFF'FFFF'FFFF'FFFEULL;
    info.total_reserved = 0x8000'0000'0000'0000ULL;
    info.staking_requirement = 25'000'000'000'000ULL;
    if (basis_points) {
        info.fee = service_nodes::fee_basis_points{1234};
        info.staking_token.data_[0] = 0x5e;
    } else
        info.fee = service_nodes::fee_portions{cryptonote::old::STAKING_PORTIONS / 10};
    info.operator_ethereum_address = c.ethereum_address;
    return info;
}

eth::event::NewServiceNodeV2 sample_registration() {
    eth::event::NewServiceNodeV2 reg{421614, 99};
    reg.sn_pubkey.data_[0] = 1;
    reg.bls_pubkey.data_[0] = 2;
    reg.ed_signature.data_[0] = 3;
    reg.fee = 500;
    auto& a = reg.contributors.emplace_back();
    a.address.data_[0] = 0x11;
    a.beneficiary = a.address;
    a.amount = 0xFFFF'FFFF'FFFF'FFFFULL;
    auto& b = reg.contributors.emplace_back();
    b.address.data_[0] = 0x22;
    b.beneficiary.data_[0] = 0x33;
    b.amount = 12345;
    return reg;
}

eth::event::ServiceNodeExit sample_exit() {
    eth::event::ServiceNodeExit exit{421614, 100};
    exit.bls_pubkey.data_[0] = 2;
    exit.returned_amount = 0xFFFF'FFFF'FFFF'FFFFULL;
    return exit;
}

// What the samples serialized to while these amounts were uint64_t (at 5c31b5b88).  Widening them
// needs no new serialization version only because a varint below 2^64 encodes the same either way.
constexpr std::string_view INFO_V8_HEX =
        "0887ad4b0000000000000202ffffffffffffffffff0185808080808080808001000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000aa00000000000000000000000000000000000000aa0000000000000000000000000000"
        "0000000000027f80010000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000070000000000000000000000000000000000000008feffffffffffffffff018080808080808080"
        "800180a0faa0ccd70599b3e6cc99b3e6cc190000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000015000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000aa00000000000000000000000000000000000000";
constexpr std::string_view INFO_V9_HEX =
        "0987ad4b0000000000000202ffffffffffffffffff0185808080808080808001000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000aa00000000000000000000000000000000000000aa0000000000000000000000000000"
        "0000000000027f80010000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000070000000000000000000000000000000000000008feffffffffffffffff018080808080808080"
        "800180a0faa0ccd705d209000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000001500000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000aa00000000000000000000000000000000000000";
constexpr std::string_view REGISTRATION_HEX =
        "00eedd1963010000000000000000000000000000000000000000000000000000000000000002000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000003000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000f403020111000000000000"
        "0000000000000000000000000000ffffffffffffffffff010122000000000000000000000000000000000000"
        "00013300000000000000000000000000000000000000b960";
constexpr std::string_view EXIT_HEX =
        "00eedd1964020000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000000000000000000ffffffffffffffffff01";

template <typename T>
void expect_reads_and_rewrites(std::string_view hex, const T& expected) {
    const auto blob = oxenc::from_hex(hex);
    T parsed;
    ASSERT_NO_THROW(serialization::parse_binary(blob, parsed));
    EXPECT_TRUE(parsed == expected);
    EXPECT_EQ(oxenc::to_hex(serialization::dump_binary(parsed)), hex);
}

TEST(stake_amounts, pre_change_blobs_read_and_rewrite_identically) {
    expect_reads_and_rewrites(INFO_V8_HEX, sample_info(false));
    // The HF23 record (unreleased then) has since gained the staking token at its end
    auto v9 = sample_info(true);
    v9.version = service_nodes::service_node_info::version_t::v9_hf23;
    expect_reads_and_rewrites(
            std::string{INFO_V9_HEX} +
                    oxenc::to_hex(v9.staking_token.data_.begin(), v9.staking_token.data_.end()),
            v9);
    expect_reads_and_rewrites(REGISTRATION_HEX, sample_registration());
    expect_reads_and_rewrites(EXIT_HEX, sample_exit());
}

template <typename T>
void expect_round_trip(T value) {
    T parsed;
    ASSERT_NO_THROW(serialization::parse_binary(serialization::dump_binary(value), parsed));
    EXPECT_TRUE(parsed == value);
}

TEST(stake_amounts, values_above_2_64_round_trip) {
    const uint128 max{~uint64_t{0}, ~uint64_t{0}};
    const uint128 just_over{1u, 0u};
    const uint128 fold_scale = uint128{25'000u} * 1'000'000'000'000'000'000u;

    for (bool bp : {false, true}) {
        auto info = sample_info(bp);
        info.contributors[0].amount = max;
        info.contributors[0].reserved = just_over;
        info.contributors[1].amount = fold_scale;
        info.contributors[1].reserved = fold_scale;
        info.total_contributed = max;
        info.total_reserved = just_over;
        info.staking_requirement = fold_scale;
        if (bp)
            info.version = service_nodes::service_node_info::version_t::v9_hf23;
        expect_round_trip(info);
    }

    auto reg = sample_registration();
    reg.contributors[0].amount = max;
    reg.contributors[1].amount = just_over;
    expect_round_trip(reg);

    auto exit = sample_exit();
    exit.returned_amount = fold_scale;
    expect_round_trip(exit);
    exit.returned_amount = max;
    expect_round_trip(exit);
}

// A 32-byte big-endian word, as hex
std::string word(const uint128& v, uint8_t above_128_bits = 0) {
    std::string w(32, '\0');
    w[15] = static_cast<char>(above_128_bits);
    const auto be = v.to_be();
    std::memcpy(w.data() + 16, be.data(), 16);
    return oxenc::to_hex(w);
}

std::string topic(const crypto::hash& h) {
    return "0x" + oxenc::to_hex(h.data_.begin(), h.data_.end());
}

ethyl::LogEntry exit_log(const uint128& returned, uint8_t above_128_bits = 0) {
    ethyl::LogEntry log{};
    log.topics = {topic(eth::contract::event::ServiceNodeExit), word(7u)};
    log.data = "0x" + word(0u) + word(returned, above_128_bits) + std::string(128, '1');
    log.blockNumber = 1000;
    return log;
}

ethyl::LogEntry registration_log(
        const uint128& amount,
        uint8_t above_128_bits = 0,
        const crypto::hash& event = eth::contract::event::NewServiceNodeV2) {
    ethyl::LogEntry log{};
    log.topics = {topic(event), word(7u)};
    log.data = "0x" + word(0u)        // initiator
             + std::string(128, '2')  // BLS public key
             + std::string(64, '3')   // service node public key
             + std::string(128, '4')  // signature
             + word(0u)               // fee
             + word(256u)             // offset to the contributors
             + word(1u)               // contributor count
             + word(0x55u) + word(0x55u) + word(amount, above_128_bits);
    log.blockNumber = 1000;
    return log;
}

constexpr auto HF23 = cryptonote::hf::hf23_larger_pulse;

TEST(stake_amounts, decoder_takes_amounts_below_2_128) {
    const uint128 max{~uint64_t{0}, ~uint64_t{0}};
    for (const uint128& v : {uint128{12345u}, uint128{1u, 0u}, max}) {
        auto exit = eth::get_log_event(1, exit_log(v), HF23);
        ASSERT_TRUE(std::holds_alternative<eth::event::ServiceNodeExit>(exit));
        EXPECT_EQ(std::get<eth::event::ServiceNodeExit>(exit).returned_amount, v);

        auto reg = eth::get_log_event(1, registration_log(v), HF23);
        ASSERT_TRUE(std::holds_alternative<eth::event::NewServiceNodeV2>(reg));
        const auto& contributors = std::get<eth::event::NewServiceNodeV2>(reg).contributors;
        ASSERT_EQ(contributors.size(), 1u);
        EXPECT_EQ(contributors[0].amount, v);
    }
}

TEST(stake_amounts, decoder_refuses_amounts_from_2_128) {
    for (uint8_t above : {1, 0x80}) {
        EXPECT_THROW(eth::get_log_event(1, exit_log(0u, above), HF23), std::overflow_error);
        EXPECT_THROW(eth::get_log_event(1, registration_log(0u, above), HF23), std::overflow_error);
    }
}

// The V3 event's topic, from the contract's ABI
TEST(stake_amounts, new_token_registration_topic) {
    EXPECT_EQ(
            topic(eth::contract::event::NewServiceNodeV3),
            "0x9ce2341b3f9b345d84e697ffba4ce6d7205901b2744309789c50636e01511abb");
}

TEST(stake_amounts, decoder_reads_new_token_registrations) {
    const uint128 amount = uint128{25'000u} * 1'000'000'000'000'000'000u;
    auto v3 = eth::get_log_event(
            1, registration_log(amount, 0, eth::contract::event::NewServiceNodeV3), HF23);
    ASSERT_TRUE(std::holds_alternative<eth::event::NewServiceNodeV3>(v3));
    auto v2 = eth::get_log_event(1, registration_log(amount), HF23);
    ASSERT_TRUE(std::holds_alternative<eth::event::NewServiceNodeV2>(v2));
    // The same fields, from the same data
    EXPECT_TRUE(
            static_cast<const eth::event::NewServiceNodeBase&>(
                    std::get<eth::event::NewServiceNodeV3>(v3)) ==
            static_cast<const eth::event::NewServiceNodeBase&>(
                    std::get<eth::event::NewServiceNodeV2>(v2)));
    EXPECT_EQ(std::get<eth::event::NewServiceNodeV3>(v3).contributors.at(0).amount, amount);
}

// A deregistered node staked in an 18-decimal token: its exit returns every contribution in full
// and charges the slash, far above 2^64, to the operator.
service_nodes::service_node_list::state_t removed_fold_node(uint64_t liquidation_height) {
    service_nodes::service_node_list::state_t state{nullptr};
    state.height = 250;
    auto& node = state.recently_removed_nodes.emplace_back();
    node.height = 100;
    node.liquidation_height = liquidation_height;
    node.type = service_nodes::service_node_list::recently_removed_node::type_t::deregister;
    crypto::secret_key seckey;
    crypto::generate_keys(node.service_node_pubkey, seckey);
    node.info.bls_public_key.data_[0] = 2;
    node.info.registration_height = 50;
    const uint128 e18 = 1'000'000'000'000'000'000u;
    auto& op = node.info.contributors.emplace_back();
    op.amount = e18 * 5'000u;
    op.ethereum_address.data_[0] = 0x11;
    auto& other = node.info.contributors.emplace_back();
    other.amount = e18 * 20'000u;
    other.ethereum_address.data_[0] = 0x22;
    node.info.staking_requirement = node.info.total_contributed = e18 * 25'000u;
    node.info.staking_token.data_[0] = 0xf0;
    return state;
}

service_nodes::service_node_list::state_t::confirm_metadata exit_confirm(uint64_t height) {
    return {.nettype = cryptonote::network_type::FAKECHAIN,
            .hf_version = HF23,
            .height = height,
            .confirmed_height = height,
            .vote_index = 0,
            .tx_index = 3,
            .my_keys = nullptr};
}

TEST(stake_amounts, exit_returns_128_bit_stakes) {
    const uint128 e18 = 1'000'000'000'000'000'000u;
    const uint128 requirement = e18 * 25'000u;
    const uint128 slash = e18 * 1'234u + 5u;

    auto state = removed_fold_node(200);
    auto exit = sample_exit();
    exit.returned_amount = requirement - slash;
    auto result = state.process_confirmed_event(exit, exit_confirm(250));
    ASSERT_TRUE(result.success);
    ASSERT_EQ(result.exit_stakes.size(), 2u);
    EXPECT_EQ(result.exit_stakes[0].amount, e18 * 5'000u);
    EXPECT_EQ(result.exit_stakes[0].liquidation, slash);
    EXPECT_EQ(result.exit_stakes[1].amount, e18 * 20'000u);
    EXPECT_EQ(result.exit_stakes[1].liquidation, 0u);
    // In the node's currency
    for (const auto& stake : result.exit_stakes)
        EXPECT_EQ(stake.staking_token.data_[0], 0xf0);
    EXPECT_TRUE(state.recently_removed_nodes.empty());

    // More than the stake back is a full return, with nothing slashed
    state = removed_fold_node(200);
    exit.returned_amount = requirement + 1u;
    result = state.process_confirmed_event(exit, exit_confirm(250));
    ASSERT_TRUE(result.success);
    EXPECT_EQ(result.exit_stakes[0].liquidation, 0u);

    // A slash beyond the operator's stake is refused, as is one before the liquidation height
    state = removed_fold_node(200);
    exit.returned_amount = requirement - e18 * 5'000u - 1u;
    EXPECT_FALSE(state.process_confirmed_event(exit, exit_confirm(250)).success);
    state = removed_fold_node(300);
    exit.returned_amount = requirement - slash;
    EXPECT_FALSE(state.process_confirmed_event(exit, exit_confirm(250)).success);
}

}  // namespace
