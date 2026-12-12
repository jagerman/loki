#include "bls/bls381_signing.h"

#include <gtest/gtest.h>
#include <oxenc/hex.h>

#include <cstring>
#include <string>
#include <string_view>

#include "common/guts.h"

using namespace std::literals;

namespace {

constexpr auto NETTYPE = cryptonote::network_type::LOCALDEV;

const auto RECIPIENT =
        tools::make_from_hex_guts<eth::address>("1111111111111111111111111111111111111111"sv);

template <typename Bytes>
std::string hex(const Bytes& b) {
    return oxenc::to_hex(b.begin(), b.end());
}

}  // namespace

TEST(bls381_signing, message_bytes) {
    // The contract builds these with abi.encodePacked(block.chainid, address(this), ...), where
    // localdev's chain ID is 31337 and its rewards contract is 0x5FC8...5707.
    const std::string prefix =
            "0000000000000000000000000000000000000000000000000000000000007a69"
            "5fc8d32690cc91d4c39d9d3abcbd16989f875707";
    const std::vector<cryptonote::claim_balance> balances{
            {tools::make_from_hex_guts<eth::address>("2222222222222222222222222222222222222222"sv),
             123456789},
            {tools::make_from_hex_guts<eth::address>("3333333333333333333333333333333333333333"sv),
             oxen::uint128{1, 2}}};
    EXPECT_EQ(
            hex(bls381_signing::rewards_message(NETTYPE, RECIPIENT, balances)),
            prefix + "1111111111111111111111111111111111111111"
                     "2222222222222222222222222222222222222222"
                     "00000000000000000000000000000000000000000000000000000000075bcd15"
                     "3333333333333333333333333333333333333333"
                     "0000000000000000000000000000000000000000000000010000000000000002");
    EXPECT_EQ(
            hex(bls381_signing::rewards_message(NETTYPE, RECIPIENT, {})),
            prefix + "1111111111111111111111111111111111111111");

    auto pubkey = tools::make_from_hex_guts<crypto::ed25519_public_key>(
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"sv);
    const std::string removal = prefix +
                                "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
                                "00000000000000000000000000000000000000000000000000000000ee6b2800";
    EXPECT_EQ(hex(bls381_signing::removal_message(NETTYPE, pubkey, 4000000000)), removal);

    // The tags are spelled out so that a change to them fails this test: they must be the
    // contract's tag of a claim of reward balances, BLS381_EXIT_TAG and BLS381_LIQUIDATE_TAG.
    EXPECT_EQ(
            bls381_signing::REWARDS_DST, "SessionSN-Rewards-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_"sv);
    EXPECT_EQ(bls381_signing::EXIT_DST, "SessionSN-Exit-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_"sv);
    EXPECT_EQ(
            bls381_signing::LIQUIDATE_DST,
            "SessionSN-Liquidate-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_"sv);
}
