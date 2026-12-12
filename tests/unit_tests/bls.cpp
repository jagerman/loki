
#include <gtest/gtest.h>
#include <oxenc/hex.h>

#include <cstdint>

#include "bls/bls_aggregator.h"
#include "bls/bls_crypto.h"
#include "common/guts.h"
#include "crypto/eth.h"

using namespace oxenc::literals;

TEST(BLS, Format) {
    auto pk = tools::make_from_guts<eth::bls_public_key>(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_hex);
    EXPECT_EQ(
            "{}"_format(pk),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    EXPECT_EQ(
            "{:z}"_format(pk),
            "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

    auto sig = tools::make_from_guts<eth::bls_signature>(
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"_hex);
    EXPECT_EQ(
            "{}"_format(sig),
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
    EXPECT_EQ(
            "{:z}"_format(sig),
            "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
}

TEST(BLS, equality) {
    auto pk1 = tools::make_from_guts<eth::bls_public_key>(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_hex);
    eth::bls_public_key pk2{};
    EXPECT_TRUE(pk1);
    EXPECT_FALSE(pk2);
    EXPECT_NE(pk1, crypto::null<eth::bls_public_key>);
    EXPECT_EQ(pk2, crypto::null<eth::bls_public_key>);

    eth::bls_public_key pk3;
    std::copy(pk1.begin(), pk1.end(), pk3.begin());
    EXPECT_EQ("{}"_format(pk1), "{}"_format(pk3));
    pk3 = pk2;
    EXPECT_EQ("{}"_format(pk3), "{}"_format(pk2));

    EXPECT_LT(pk2, pk1);
    EXPECT_GT(pk1, pk2);
}

TEST(BLS, signatures) {
    auto sk = tools::make_from_guts<eth::bls_secret_key>(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_hex);

    auto pk = get_pubkey(sk);
    ASSERT_EQ(
            "{}"_format(pk),
            "14c6615c4fbecfa4a2c2197ae8152904ce2c0d9daab228650993959c9d5c322c"
            "1310113ec96bd4f56c1a3abb96dea45ffb8d785ea7a55faf38e12bfd92ba179b");

    auto hash1 = crypto::keccak("hello world!"sv);
    ASSERT_EQ(
            "{}"_format(hash1), "57caa176af1ac0433c5df30e8dabcd2ec1af1e92a26eced5f719b88458777cd6");

    auto hash2 = crypto::keccak("Hello World!\n"sv);
    ASSERT_EQ(
            "{}"_format(hash2), "dc85a6bbfd4658040ef305c9333cf0d5a82ede2854f112549f3925df6b2c0e71");

    constexpr auto mainnet = cryptonote::network_type::MAINNET;
    auto sig1 = eth::sign(mainnet, sk, hash1, &crypto::null<eth::address>);
    EXPECT_TRUE(eth::verify(mainnet, sig1, pk, hash1, &crypto::null<eth::address>));

    EXPECT_EQ(
            "{}"_format(sig1),
            "28dcb2b1512acd2eb2405c6e25cdfa3172b3f3244f4f13b32c5cb0a6e52de22f"
            "1d1c84e8b728675709c43c53d465601fb7cde902470547fc92e39f47820a2cc3"
            "25c76fabbab649f9e786d727cc4c5123e1ec677087b920cc3bcd7e6701ed3953"
            "236410a224c9ba5eccf6189533838c9ef8e0b4354ae11556c705650b9d6a7cc6");

    auto sig2 = eth::sign(mainnet, sk, hash2, &crypto::null<eth::address>);
    EXPECT_EQ(
            "{}"_format(sig2),
            "04da80bc677397dbd11c1a1a68ba0525e5e461c0eed3011af2445173c5331536"
            "2f72a0cb8043ac3f5345b218e0cb4d5e2a76da9450d18eeccc8b10a0e97abed7"
            "2bd7d00154ca33fa1491457dddfcd3874c2892a1e7bead5b4a9b8a588bb8edfe"
            "23b92cef33ef5fe950f166b4902ac98d6b96c7bc6a537c275bc9044c6b42ff3d");
    EXPECT_TRUE(eth::verify(mainnet, sig2, pk, hash2, &crypto::null<eth::address>));
    EXPECT_FALSE(eth::verify(mainnet, sig1, pk, hash2, &crypto::null<eth::address>));
    EXPECT_FALSE(eth::verify(mainnet, sig2, pk, hash1, &crypto::null<eth::address>));
    EXPECT_FALSE(eth::verify(
            mainnet,
            sig1,
            get_pubkey(eth::generate_bls_key()),
            hash1,
            &crypto::null<eth::address>));

    auto sig1_broken = sig1;
    *(sig1_broken.data() + 127) = 0xc7;
    auto sig2_broken = sig2;
    *(sig2_broken.data() + 25) = 0x42;
    EXPECT_FALSE(eth::verify(mainnet, sig1_broken, pk, hash1, &crypto::null<eth::address>));
    EXPECT_FALSE(eth::verify(mainnet, sig2_broken, pk, hash2, &crypto::null<eth::address>));

    // Test that a different contract results in different signature/verification:
    auto contract_addr =
            tools::make_from_hex_guts<eth::address>("0x3433798131A72d99C5779E2B4998B17039941F7b"sv);
    auto sig2b = eth::sign(mainnet, sk, hash2, &contract_addr);
    EXPECT_NE("{}"_format(sig2), "{}"_format(sig2b));
    EXPECT_TRUE(eth::verify(mainnet, sig2b, pk, hash2, &contract_addr));
    EXPECT_FALSE(eth::verify(mainnet, sig2, pk, hash2, &contract_addr));
    EXPECT_EQ(
            "{}"_format(sig2b),
            "219efae61cb5c45e0d5a253a1438d03006f324971668579bd31494390b02982e"
            "0341f283f79d1c2adfa74005a2948c0092a3ed4d683e6488880047c31b4811e5"
            "1684a9fe7e85c7aaca017c770294aa08fa9303e659773f11b1369cd541c395b1"
            "2a66ecf20e0372b8cff3a52f65442c96c5eb3fe066bdb50f1f1c82898d80df9e");

    // Test that omitting the argument isn't the same as specifying a null address.
    constexpr auto devnet = cryptonote::network_type::DEVNET;
    auto sig3 = eth::sign(devnet, sk, hash2);
    auto sig3b = eth::sign(devnet, sk, hash2, &crypto::null<eth::address>);
    EXPECT_NE("{}"_format(sig3), "{}"_format(sig3b));
    EXPECT_TRUE(eth::verify(devnet, sig3, pk, hash2));
    EXPECT_FALSE(eth::verify(devnet, sig3b, pk, hash2));
}

// The updateRewardsBalances message, against bytes derived independently of oxend from the
// contract's encoding (ServiceNodeRewards.sol: abi.encodePacked(rewardsTag, recipientAddress,
// balances), with rewardsTag = keccak256(abi.encodePacked("BLS_SIG_TRYANDINCREMENT_REWARDS",
// block.chainid, address(this))) and each balance a token address and a uint256), computed with
// ethers' solidityPacked and keccak256 for mainnet's chain id (42161) and rewards contract.
TEST(BLS, rewards_balances_message) {
    using namespace std::literals;
    const auto tag = eth::build_tag_hash(eth::tag::REWARDS, cryptonote::network_type::MAINNET);
    EXPECT_EQ(
            oxenc::to_hex(tag.begin(), tag.end()),
            "824f3f0349e03cef3d1d92c17fa08d33efbeed9372cee49a60d01258b05bb5e6");
    const auto old_tag = eth::build_tag_hash(eth::tag::REWARD, cryptonote::network_type::MAINNET);
    EXPECT_EQ(
            oxenc::to_hex(old_tag.begin(), old_tag.end()),
            "8ef21a6f151a224f0b101c51e6e587b27d26c1f4c16e72874221f0102fa68ae7");

    const auto recipient =
            tools::make_from_hex_guts<eth::address>("1111111111111111111111111111111111111111"sv);
    const std::vector<cryptonote::claim_balance> balances{
            {tools::make_from_hex_guts<eth::address>("0123456789abcdef0123456789abcdef01234567"sv),
             oxen::uint128{25'000u} * 1'000'000'000'000'000'000u},
            {tools::make_from_hex_guts<eth::address>("10Ea9E5303670331Bdddfa66A4cEA47dae4fcF3b"sv),
             123'456'789'012u}};
    const auto msg = eth::bn254_scheme::rewards_balances_message(
            cryptonote::network_type::MAINNET, recipient, balances);
    EXPECT_EQ(
            oxenc::to_hex(msg.begin(), msg.end()),
            "824f3f0349e03cef3d1d92c17fa08d33efbeed9372cee49a60d01258b05bb5e6"
            "1111111111111111111111111111111111111111"
            "0123456789abcdef0123456789abcdef01234567"
            "00000000000000000000000000000000000000000000054b40b1f852bda00000"
            "10ea9e5303670331bdddfa66a4cea47dae4fcf3b"
            "0000000000000000000000000000000000000000000000000000001cbe991a14");
}

namespace {
eth::address token_of(uint8_t id) {
    eth::address a{};
    a.data_[0] = id;
    a.data_[19] = 0xff;
    return a;
}

std::vector<cryptonote::claim_balance> parsed_balances(std::string_view body) {
    oxenc::bt_dict_consumer d{body};
    return eth::consume_balances(d);
}
}  // namespace

// The balances of a bls.get_rewards_balances reply read back as they were written, whatever the
// size of each amount's minimal big-endian bytes (0, as 0 has, can't be claimed but must decode).
TEST(BLS, rewards_balances_round_trip) {
    const std::vector<cryptonote::claim_balance> balances{
            {token_of(1), oxen::uint128{0u}},
            {token_of(2), oxen::uint128{5u}},                                   // 1 byte
            {token_of(3), oxen::uint128{0x8000'0000'0000'0001u}},               // 8 bytes
            {token_of(4), oxen::uint128{0x8000'0000'0000'0000u, 3u}},           // 16 bytes
            {token_of(5), oxen::uint128{5u, 0x29c3'4d6a'0cbb'f640u}},           // FOLD-scale
    };
    oxenc::bt_dict_producer d;
    eth::append_balances(d, balances);
    EXPECT_EQ(parsed_balances(std::move(d).str()), balances);
}

// An amount that isn't a minimal big-endian encoding is refused: more than 16 bytes, or a leading
// zero byte.
TEST(BLS, rewards_balances_malformed) {
    using namespace std::literals;
    for (std::string_view amount : {"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11"sv,
                                    "\x00\x01"sv,
                                    "\x00"sv}) {
        oxenc::bt_dict_producer d;
        {
            auto l = d.append_list("balances");
            auto entry = l.append_list();
            entry.append(tools::view_guts(token_of(1)));
            entry.append(amount);
        }
        EXPECT_THROW(parsed_balances(std::move(d).str()), std::invalid_argument) << oxenc::to_hex(amount);
    }
}

// A bls.get_rewards_balances reply, as a service node builds it, is accepted for the request of the
// address, balances and height that it signed, and for no other.
TEST(BLS, rewards_balances_reply) {
    const auto recipient = tools::make_from_guts<eth::address>(
            "0123456789abcdef0123456789abcdef01234567"_hex);
    const std::vector<cryptonote::claim_balance> balances{
            {token_of(0x10), oxen::uint128{0x0b9a'c0f4'4ff3u}},
            {token_of(0x5f), oxen::uint128{5u, 0x29c3'4d6a'0cbb'f640u}},
    };
    eth::bls_signature sig;
    for (size_t i = 0; i < sizeof(sig.data_); i++)
        sig.data_[i] = static_cast<unsigned char>(i);

    oxenc::bt_dict_producer d;
    d.append("address", tools::view_guts(recipient));
    eth::append_balances(d, balances);
    d.append("height", 339);
    d.append("signature", tools::view_guts(sig));
    const auto reply = std::move(d).str();

    eth::rewards_response<eth::bn254_scheme> request{};
    request.addr = recipient;
    request.balances = balances;
    request.height = 339;
    EXPECT_EQ(eth::parse_reward_reply(request, reply), sig);

    auto other = request;
    other.balances[1].amount += 1u;
    EXPECT_THROW(eth::parse_reward_reply(other, reply), std::runtime_error);
    other = request;
    other.height = 340;
    EXPECT_THROW(eth::parse_reward_reply(other, reply), std::runtime_error);
}
