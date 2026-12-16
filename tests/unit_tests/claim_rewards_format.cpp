#include "daemon/claim_rewards_format.h"

#include <gtest/gtest.h>

namespace {

using namespace std::literals;
using nlohmann::json;

// Returns `count` copies of the hex `byte_hex`.
std::string repeated(std::string_view byte_hex, size_t count) {
    std::string result;
    for (size_t i = 0; i < count; i++)
        result += byte_hex;
    return result;
}

// A BN254 response, as bls_rewards_request gives it: binary fields in hex without "0x".
TEST(claim_rewards_format, bn254) {
    const json response{
            {"address", "0x1111111111111111111111111111111111111111"},
            {"amount", 123'456'789'012},
            {"height", 1234},
            {"msg_to_sign", "abcdef"},
            {"signature", repeated("a0", 32) + repeated("a1", 32) + repeated("a2", 32) + repeated("a3", 32)},
            {"aggregate_pubkey", repeated("55", 64)},
            {"non_signer_indices", {3, 7}}};
    const auto sig0 = "0x" + repeated("a0", 32);
    const auto sig1 = "0x" + repeated("a1", 32);
    const auto sig2 = "0x" + repeated("a2", 32);
    const auto sig3 = "0x" + repeated("a3", 32);
    EXPECT_EQ(
            daemonize::format_bn254_rewards_claim(response),
            "Rewards contract call: updateRewardsBalance(recipientAddress, recipientRewards, "
            "blsSignature, ids)\n"
            "  recipientAddress: 0x1111111111111111111111111111111111111111\n"
            "  recipientRewards: 123456789012 (123.456789012 SESH)\n"
            "  blsSignature:     [" + sig0 + "," + sig1 + "," + sig2 + "," + sig3 + "]\n"
            "    sigs0: " + sig0 + "\n"
            "    sigs1: " + sig1 + "\n"
            "    sigs2: " + sig2 + "\n"
            "    sigs3: " + sig3 + "\n"
            "  ids:              [3,7]\n"
            "Rewards at height: 1234\n"
            "Signed message:    0xabcdef\n");

    auto short_sig = response;
    short_sig["signature"] = repeated("a0", 96);
    EXPECT_THROW(daemonize::format_bn254_rewards_claim(short_sig), std::runtime_error);
}

// A BLS12-381 response, as bls381_rewards_request gives it, with two balances (one above 2^64, as
// an 18-decimal token's are) and no non-signers.
TEST(claim_rewards_format, bls381) {
    const auto recipient = "2222222222222222222222222222222222222222"s;
    const auto token_a = "06c302aff6bbefd71d17f6ccabb56a9a8744b243"s;
    const auto token_b = "10ea9e5303670331bdddfa66a4cea47dae4fcf3b"s;
    const auto balances = token_a + "0000000000000000000000000000000000000000000000056bc75e2d63100000" +
                          token_b + "0000000000000000000000000000000000000000000000000000000000000064";
    const auto prefix = "0000000000000000000000000000000000000000000000000000000000007a69"
                        "5fc8d32690cc91d4c39d9d3abcbd16989f875707"s;
    std::string signature;
    for (auto byte : {"b0"sv, "b1"sv, "b2"sv, "b3"sv, "b4"sv, "b5"sv})
        signature += repeated(byte, 32);
    const json response{
            {"address", "0x" + recipient},
            {"balances",
             {{{"token", "0x06c302afF6bbEFd71d17F6cCaBb56A9a8744b243"}, {"amount", "0x56bc75e2d63100000"}},
              {{"token", "0x10Ea9E5303670331Bdddfa66A4cEA47dae4fcF3b"}, {"amount", "0x64"}}}},
            {"height", 5678},
            {"message", prefix + recipient + balances},
            {"signature", signature},
            {"aggregate_pubkey", repeated("55", 96)},
            {"non_signer_indices", json::array()}};
    std::vector<std::string> w;
    for (auto byte : {"b0"sv, "b1"sv, "b2"sv, "b3"sv, "b4"sv, "b5"sv})
        w.push_back("0x" + repeated(byte, 32));
    EXPECT_EQ(
            daemonize::format_bls381_rewards_claim(response),
            "Rewards contract call: updateRewardsBalances(recipientAddress, balances, blsSignature, "
            "ids)\n"
            "  recipientAddress: 0x" + recipient + "\n"
            "  balances:         0x" + balances + "\n"
            "    0x" + token_a + ": 100000000000000000000\n"
            "    0x" + token_b + ": 100\n"
            "  blsSignature:     [" + w[0] + "," + w[1] + "," + w[2] + "," + w[3] + "," + w[4] + "," + w[5] + "]\n"
            "    [0]: " + w[0] + "\n"
            "    [1]: " + w[1] + "\n"
            "    [2]: " + w[2] + "\n"
            "    [3]: " + w[3] + "\n"
            "    [4]: " + w[4] + "\n"
            "    [5]: " + w[5] + "\n"
            "  ids:              []\n"
            "Rewards at height: 5678\n"
            "Signed message:    0x" + prefix + recipient + balances + "\n");

    // The balances must be what was signed.
    auto other = response;
    other["balances"][1]["amount"] = "0x65";
    EXPECT_THROW(daemonize::format_bls381_rewards_claim(other), std::runtime_error);
}

}  // namespace
