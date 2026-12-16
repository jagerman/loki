#pragma once

#include <nlohmann/json.hpp>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "common/format.h"
#include "common/uint128_format.h"
#include "common/uint128_json.h"
#include "cryptonote_basic/cryptonote_format_utils.h"

namespace daemonize {

namespace detail {

    // Returns the lower-case hex of a binary RPC response field, without any "0x" prefix, after
    // checking that it is `bytes` bytes long (any length if `bytes` is 0).
    inline std::string response_hex(
            const nlohmann::json& response, std::string_view field, size_t bytes = 0) {
        auto hex = response.at(field).get<std::string_view>();
        if (hex.starts_with("0x") || hex.starts_with("0X"))
            hex.remove_prefix(2);
        if (bytes && hex.size() != 2 * bytes)
            throw std::runtime_error{
                    "The response's `{}` is {} hex digits, not the expected {}"_format(
                            field, hex.size(), 2 * bytes)};
        std::string result{hex};
        for (auto& c : result)
            if (c >= 'A' && c <= 'F')
                c += 'a' - 'A';
        return result;
    }

    // Returns `hex` as 32-byte words, each "0x"-prefixed, and the words as the one-line array that
    // a contract call takes for a fixed array or a tuple of them.
    inline std::pair<std::vector<std::string>, std::string> words(std::string_view hex) {
        std::vector<std::string> result;
        for (size_t i = 0; i < hex.size(); i += 64)
            result.push_back("0x" + std::string{hex.substr(i, 64)});
        return {result, "[{}]"_format(fmt::join(result, ","))};
    }

    // Returns the response's non-signer IDs as the one-line array that the contract call takes.
    inline std::string ids(const nlohmann::json& response) {
        return "[{}]"_format(
                fmt::join(response.at("non_signer_indices").get<std::vector<uint64_t>>(), ","));
    }

}  // namespace detail

// Returns what the claim_rewards command prints for `response`, a bls_rewards_request response:
// every argument of the BN254 rewards contract's updateRewardsBalance, as a manual call takes it,
// with the height of the rewards and the signed message for reference.  The 128-byte signature is
// the contract's BLSSignatureParams words sigs0 to sigs3 in that order, which is the order that
// oxend writes them in.
inline std::string format_bn254_rewards_claim(const nlohmann::json& response) {
    const auto amount = response.at("amount").get<uint64_t>();
    const auto [sigs, sig_tuple] = detail::words(detail::response_hex(response, "signature", 128));
    return "Rewards contract call: updateRewardsBalance(recipientAddress, recipientRewards, "
           "blsSignature, ids)\n"
           "  recipientAddress: {}\n"
           "  recipientRewards: {} ({} SESH)\n"
           "  blsSignature:     {}\n"
           "    sigs0: {}\n"
           "    sigs1: {}\n"
           "    sigs2: {}\n"
           "    sigs3: {}\n"
           "  ids:              {}\n"
           "Rewards at height: {}\n"
           "Signed message:    0x{}\n"_format(
                   response.at("address").get<std::string_view>(),
                   amount,
                   cryptonote::print_money(amount, cryptonote::strip_zeros::yes),
                   sig_tuple,
                   sigs[0],
                   sigs[1],
                   sigs[2],
                   sigs[3],
                   detail::ids(response),
                   response.at("height").get<uint64_t>(),
                   detail::response_hex(response, "msg_to_sign"));
}

// Returns what the claim_rewards command prints for `response`, a bls381_rewards_request response:
// every argument of the rewards contract's BLS12-381 updateRewardsBalances, as a manual call takes
// it, with each balance listed and the height of the rewards and the signed message for reference.
// `balances` is each balance's 20-byte token and 32-byte big-endian amount, which is also how the
// signed message ends; the 192-byte signature is the six words of the contract's bytes32[6].
inline std::string format_bls381_rewards_claim(const nlohmann::json& response) {
    std::string balances;
    std::string listed;
    for (const auto& b : response.at("balances")) {
        const auto token = detail::response_hex(b, "token", 20);
        const auto amount = b.at("amount").get<oxen::uint128>();
        balances += "{}{:032x}{:016x}{:016x}"_format(token, 0, amount.hi(), amount.lo());
        listed += "    0x{}: {}\n"_format(token, amount);
    }
    const auto message = detail::response_hex(response, "message");
    if (balances.empty() || !message.ends_with(balances))
        throw std::runtime_error{"The response's balances are not the end of its signed message"};
    const auto [sig_words, sig_array] =
            detail::words(detail::response_hex(response, "signature", 192));
    return "Rewards contract call: updateRewardsBalances(recipientAddress, balances, blsSignature, "
           "ids)\n"
           "  recipientAddress: {}\n"
           "  balances:         0x{}\n"
           "{}"
           "  blsSignature:     {}\n"
           "    [0]: {}\n"
           "    [1]: {}\n"
           "    [2]: {}\n"
           "    [3]: {}\n"
           "    [4]: {}\n"
           "    [5]: {}\n"
           "  ids:              {}\n"
           "Rewards at height: {}\n"
           "Signed message:    0x{}\n"_format(
                   response.at("address").get<std::string_view>(),
                   balances,
                   listed,
                   sig_array,
                   sig_words[0],
                   sig_words[1],
                   sig_words[2],
                   sig_words[3],
                   sig_words[4],
                   sig_words[5],
                   detail::ids(response),
                   response.at("height").get<uint64_t>(),
                   message);
}

}  // namespace daemonize
