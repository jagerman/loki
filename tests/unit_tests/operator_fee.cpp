#include "cryptonote_core/operator_fee.h"

#include <gtest/gtest.h>

#include <random>

#include "common/guts.h"
#include "cryptonote_core/service_node_list.h"
#include "serialization/binary_utils.h"

namespace {

using service_nodes::fee_basis_points;
using service_nodes::fee_portions;
using service_nodes::to_basis_points;
using service_nodes::to_portions;
using version_t = service_nodes::service_node_info::version_t;

constexpr uint64_t P = cryptonote::old::STAKING_PORTIONS;

// Every fee in basis points, stored as portions the way registrations before HF23 stored it,
// converts back to exactly itself.
TEST(operator_fee, every_basis_point_round_trips) {
    for (uint64_t bp = 0; bp <= cryptonote::STAKING_FEE_BASIS; bp++) {
        const auto stored = to_portions(fee_basis_points{bp});
        ASSERT_EQ(stored.portions, (oxen::uint128{bp} * P / 10000).to_u64()) << bp;
        ASSERT_EQ(to_basis_points(stored), fee_basis_points{bp}) << bp;
    }
}

TEST(operator_fee, portions_round_to_nearest) {
    EXPECT_EQ(to_basis_points(fee_portions{0}), fee_basis_points{0});
    EXPECT_EQ(to_basis_points(fee_portions{P}), fee_basis_points{10000});
    EXPECT_EQ(to_basis_points(fee_portions{P / 2}), fee_basis_points{5000});
    EXPECT_EQ(to_basis_points(fee_portions{P / 3}), fee_basis_points{3333});
    EXPECT_EQ(to_basis_points(fee_portions{P / 3 * 2}), fee_basis_points{6667});
    // Either side of the half-way point between 1234 and 1235 basis points
    const uint64_t half = (oxen::uint128{12345} * P / 100000).to_u64();
    EXPECT_EQ(to_basis_points(fee_portions{half - 1000}), fee_basis_points{1234});
    EXPECT_EQ(to_basis_points(fee_portions{half + 1000}), fee_basis_points{1235});
    // A raw (not basis-point) portions value: 10% of the old portions, to the nearest
    EXPECT_EQ(to_basis_points(fee_portions{P / 10 + 12345}), fee_basis_points{1000});
}

// The HF23 transition makes every node's record, and every recently removed node's, an HF23 one
// (its fee in basis points, staked in SESH), as new (copy-on-write) infos.
TEST(operator_fee, hf23_transition_converts_every_node) {
    service_nodes::service_node_list::state_t state{nullptr};
    std::mt19937_64 rng{23};
    std::vector<std::pair<uint64_t, std::shared_ptr<const service_nodes::service_node_info>>>
            before;
    for (uint64_t i = 0; i < 50; i++) {
        auto info = std::make_shared<service_nodes::service_node_info>();
        info->fee = i == 0 ? fee_portions{P}
                  : i == 1 ? fee_portions{0}
                  : i % 2  ? to_portions(fee_basis_points{rng() % 10001})
                           : fee_portions{rng() % P};
        crypto::public_key pk{};
        pk.data_[0] = static_cast<unsigned char>(i);
        before.emplace_back(std::get<fee_portions>(info->fee).portions, info);
        state.service_nodes_infos.emplace(pk, std::move(info));
    }
    auto& removed = state.recently_removed_nodes.emplace_back();
    removed.info.fee = to_portions(fee_basis_points{1234});

    state.convert_infos_to_hf23(cryptonote::network_type::FAKECHAIN);
    const auto sesh = tools::make_from_hex_guts<eth::address>(
            cryptonote::get_config(cryptonote::network_type::FAKECHAIN).ETHEREUM_SESH_TOKEN);

    for (const auto& [pk, info] : state.service_nodes_infos) {
        const auto& [portions, old_info] = before.at(pk.data_[0]);
        ASSERT_TRUE(std::holds_alternative<fee_basis_points>(info->fee)) << int{pk.data_[0]};
        EXPECT_EQ(std::get<fee_basis_points>(info->fee), to_basis_points(fee_portions{portions}));
        EXPECT_EQ(info->staking_token, sesh);
        // A new info: the one any earlier state holds is unchanged
        EXPECT_NE(info, old_info);
        EXPECT_TRUE(std::holds_alternative<fee_portions>(old_info->fee));
        EXPECT_FALSE(old_info->staking_token);
    }
    EXPECT_EQ(std::get<fee_basis_points>(removed.info.fee), fee_basis_points{1234});
    EXPECT_EQ(removed.info.staking_token, sesh);
}

eth::address sample_token() {
    eth::address token{};
    token.data_[0] = 0x5e;
    token.data_[19] = 0x01;
    return token;
}

service_nodes::service_node_info sample_info(service_nodes::operator_fee fee) {
    service_nodes::service_node_info info;
    info.registration_height = 1'234'567;
    info.active_since_height = 1'234'600;
    info.staking_requirement = 25'000'000'000'000;
    info.total_contributed = info.staking_requirement;
    info.contributors.emplace_back().amount = info.staking_requirement;
    info.registration_hf_version = cryptonote::hf::hf21_eth;
    info.bls_public_key.data_[3] = 0x42;
    info.operator_ethereum_address.data_[5] = 0x17;
    info.fee = fee;
    if (std::holds_alternative<fee_basis_points>(fee))
        info.staking_token = sample_token();
    return info;
}

// A record with a fee in portions is written as before HF23, at v8, and reads back the same.
TEST(operator_fee, portions_record_is_v8) {
    auto info = sample_info(fee_portions{P / 10 + 12345});
    const auto blob = serialization::dump_binary(info);
    ASSERT_FALSE(blob.empty());
    EXPECT_EQ(blob[0], static_cast<char>(version_t::v8_ethereum_address));

    service_nodes::service_node_info loaded;
    serialization::parse_binary(blob, loaded);
    EXPECT_EQ(loaded.version, version_t::v8_ethereum_address);
    EXPECT_EQ(loaded.fee, service_nodes::operator_fee{fee_portions{P / 10 + 12345}});
    EXPECT_EQ(loaded, info);
    EXPECT_EQ(serialization::dump_binary(loaded), blob);
}

TEST(operator_fee, basis_points_record_is_v9) {
    auto info = sample_info(fee_basis_points{1234});
    const auto blob = serialization::dump_binary(info);
    ASSERT_FALSE(blob.empty());
    EXPECT_EQ(blob[0], static_cast<char>(version_t::v9_hf23));

    service_nodes::service_node_info loaded;
    serialization::parse_binary(blob, loaded);
    EXPECT_EQ(loaded.version, version_t::v9_hf23);
    EXPECT_EQ(loaded.fee, service_nodes::operator_fee{fee_basis_points{1234}});
    EXPECT_EQ(loaded.staking_token, sample_token());
    EXPECT_EQ(serialization::dump_binary(loaded), blob);
}

// The fee kind is in the version alone: with the same fee value, the two records differ only in the
// version byte, and in the staking token that ends the HF23 record.
TEST(operator_fee, fee_kind_is_only_the_version) {
    auto portions = sample_info(fee_portions{1234});
    auto bp = sample_info(fee_basis_points{1234});
    const auto blob8 = serialization::dump_binary(portions);
    auto blob9 = serialization::dump_binary(bp);
    ASSERT_EQ(blob9.size(), blob8.size() + sizeof(eth::address));
    EXPECT_NE(blob9[0], blob8[0]);
    const auto token = sample_token();
    EXPECT_EQ(
            blob9.substr(blob8.size()),
            std::string(reinterpret_cast<const char*>(token.data_.data()), sizeof(token)));
    blob9.resize(blob8.size());
    blob9[0] = blob8[0];
    EXPECT_EQ(blob9, blob8);
}

// A record with a fee in basis points is written whole at the newest version even when its info
// was read at an older one (as a recently removed node's frozen info can be).
TEST(operator_fee, basis_points_record_from_an_old_version) {
    auto info = sample_info(fee_basis_points{500});
    info.version = version_t::v7_decommission_reason;
    const auto blob = serialization::dump_binary(info);
    service_nodes::service_node_info loaded;
    serialization::parse_binary(blob, loaded);
    EXPECT_EQ(loaded.version, version_t::v9_hf23);
    EXPECT_EQ(loaded.fee, service_nodes::operator_fee{fee_basis_points{500}});
    EXPECT_EQ(loaded.staking_token, sample_token());
    EXPECT_EQ(loaded.bls_public_key, info.bls_public_key);
    EXPECT_EQ(loaded.operator_ethereum_address, info.operator_ethereum_address);
}

TEST(operator_fee, portions_record_past_v8_does_not_serialize) {
    auto info = sample_info(fee_portions{1234});
    info.version = version_t::v9_hf23;
    EXPECT_THROW(serialization::dump_binary(info), std::logic_error);
}

// The staking token goes with the HF23 record: one without it, or a record from before HF23 with
// one, is an internal error.
TEST(operator_fee, staking_token_only_in_hf23_records) {
    auto bp = sample_info(fee_basis_points{1234});
    bp.staking_token = {};
    EXPECT_THROW(serialization::dump_binary(bp), std::logic_error);
    auto portions = sample_info(fee_portions{1234});
    portions.staking_token = sample_token();
    EXPECT_THROW(serialization::dump_binary(portions), std::logic_error);
}

}  // namespace
