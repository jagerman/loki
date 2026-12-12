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

eth::bls381_public_key sample_bls381_key() {
    eth::bls381_public_key key{};
    key.data_[0] = 0xa4;
    key.data_[47] = 0x81;
    return key;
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
    return info;
}

// A v8 record, which has no fee kind, reads as a fee in portions, with no staking token or
// BLS12-381 key, held at the newest format, which it is written at from then on.
TEST(operator_fee, v8_record_reads_as_portions) {
    auto info = sample_info(fee_portions{P / 10 + 12345});
    info.version = version_t::v8_ethereum_address;
    const auto blob = serialization::dump_binary(info);
    ASSERT_FALSE(blob.empty());
    EXPECT_EQ(blob[0], static_cast<char>(version_t::v8_ethereum_address));

    service_nodes::service_node_info loaded;
    serialization::parse_binary(blob, loaded);
    EXPECT_EQ(loaded.version, version_t::v9_fee_kind_staking_token_bls381);
    EXPECT_EQ(loaded.fee, service_nodes::operator_fee{fee_portions{P / 10 + 12345}});
    EXPECT_FALSE(loaded.staking_token);
    EXPECT_FALSE(loaded.bls381_public_key);
    EXPECT_EQ(loaded.bls_public_key, info.bls_public_key);
    EXPECT_EQ(loaded.operator_ethereum_address, info.operator_ethereum_address);

    const auto blob9 = serialization::dump_binary(loaded);
    EXPECT_EQ(blob9[0], static_cast<char>(version_t::v9_fee_kind_staking_token_bls381));
    service_nodes::service_node_info reloaded;
    serialization::parse_binary(blob9, reloaded);
    EXPECT_EQ(reloaded, loaded);
}

// A v9 record round-trips with either kind of fee, with or without a staking token and a BLS12-381
// key: none of them depends on another.
TEST(operator_fee, v9_record_round_trips) {
    for (auto fee : {service_nodes::operator_fee{fee_portions{P / 3}},
                     service_nodes::operator_fee{fee_basis_points{1234}}})
        for (bool token : {false, true})
            for (bool bls381 : {false, true}) {
                SCOPED_TRACE("fee kind {}, token {}, bls381 {}"_format(fee.index(), token, bls381));
                auto info = sample_info(fee);
                if (token)
                    info.staking_token = sample_token();
                if (bls381)
                    info.bls381_public_key = sample_bls381_key();
                const auto blob = serialization::dump_binary(info);
                ASSERT_FALSE(blob.empty());
                EXPECT_EQ(blob[0], static_cast<char>(version_t::v9_fee_kind_staking_token_bls381));

                service_nodes::service_node_info loaded;
                serialization::parse_binary(blob, loaded);
                EXPECT_EQ(loaded, info);
                EXPECT_EQ(serialization::dump_binary(loaded), blob);
            }
}

// The fee kind is its flag alone: two records with the same fee value differ only in that byte.
TEST(operator_fee, fee_kind_is_the_flag) {
    auto portions_info = sample_info(fee_portions{1234});
    auto bp_info = sample_info(fee_basis_points{1234});
    const auto portions = serialization::dump_binary(portions_info);
    const auto bp = serialization::dump_binary(bp_info);
    ASSERT_EQ(portions.size(), bp.size());
    size_t differences = 0;
    for (size_t i = 0; i < bp.size(); i++)
        differences += portions[i] != bp[i];
    EXPECT_EQ(differences, 1);
}

// A fee kind flag other than 0 or 1 is invalid.
TEST(operator_fee, invalid_fee_kind) {
    auto bp_info = sample_info(fee_basis_points{1234});
    auto portions_info = sample_info(fee_portions{1234});
    auto blob = serialization::dump_binary(bp_info);
    const auto portions = serialization::dump_binary(portions_info);
    for (size_t i = 0; i < blob.size(); i++)
        if (blob[i] != portions[i]) {
            blob[i] = 2;
            break;
        }
    service_nodes::service_node_info loaded;
    EXPECT_THROW(serialization::parse_binary(blob, loaded), std::exception);
}

}  // namespace
