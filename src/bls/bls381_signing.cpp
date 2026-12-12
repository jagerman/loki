#include "bls381_signing.h"

#include "common/bigint.h"
#include "common/guts.h"
#include "networks.h"

namespace bls381_signing {

contract_prefix_t contract_prefix(cryptonote::network_type nettype) {
    const auto& config = get_config(nettype);
    return tools::concat_guts<uint8_t>(
            tools::encode_integer_be<INTEGER_SIZE>(config.ETHEREUM_CHAIN_ID),
            tools::make_from_hex_guts<eth::address>(config.ETHEREUM_REWARDS_CONTRACT));
}

std::vector<uint8_t> rewards_message(
        cryptonote::network_type nettype,
        const eth::address& recipient,
        std::span<const cryptonote::claim_balance> balances) {
    auto head = tools::concat_guts<uint8_t>(contract_prefix(nettype), recipient);
    std::vector<uint8_t> msg{head.begin(), head.end()};
    msg.reserve(head.size() + balances.size() * (sizeof(eth::address) + INTEGER_SIZE));
    for (const auto& b : balances) {
        auto entry = tools::concat_guts<uint8_t>(
                b.token, tools::encode_integer_be<INTEGER_SIZE>(b.amount.hi(), b.amount.lo()));
        msg.insert(msg.end(), entry.begin(), entry.end());
    }
    return msg;
}

removal_message_t removal_message(
        cryptonote::network_type nettype,
        const crypto::ed25519_public_key& sn_pubkey,
        uint64_t timestamp) {
    return tools::concat_guts<uint8_t>(
            contract_prefix(nettype), sn_pubkey, tools::encode_integer_be<INTEGER_SIZE>(timestamp));
}

}  // namespace bls381_signing
