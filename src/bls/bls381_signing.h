#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include "blockchain_db/sqlite/accrued_history.h"
#include "crypto/crypto.h"
#include "crypto/eth.h"
#include "cryptonote_config.h"

// These are the messages that service nodes sign with their BLS12-381 keys for the rewards
// contract, and the domain separation tags of those signatures.  The contract rebuilds each
// message from the values it is given, so these must match it byte for byte.
namespace bls381_signing {

/// The domain separation tag of the BLS12-381 signature of a recipient's reward balances, which
/// signs the message that `rewards_message` builds.  Its first part, `SessionSN-Rewards-V01`, names
/// Session service nodes, reward balances in every currency and version 1 of that message.  The
/// comment at the top of bls/bls381.h explains what a domain separation tag is, why each kind of
/// signed message has its own, and what the rest of this tag means.
inline constexpr std::string_view REWARDS_DST =
        "SessionSN-Rewards-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_";

/// The domain separation tag of the BLS12-381 signature of a node's exit, which signs the message
/// that `removal_message` builds.  Its first part, `SessionSN-Exit-V01`, names Session service
/// nodes, exits and version 1 of that message; see REWARDS_DST for the rest.
inline constexpr std::string_view EXIT_DST = "SessionSN-Exit-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_";

/// The domain separation tag of the BLS12-381 signature of a node's liquidation, which signs the
/// message that `removal_message` builds (the same message as an exit, which this tag keeps apart
/// from it).  Its first part, `SessionSN-Liquidate-V01`, names Session service nodes,
/// liquidations and version 1 of that message; see REWARDS_DST for the rest.
inline constexpr std::string_view LIQUIDATE_DST =
        "SessionSN-Liquidate-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_";

/// The size of an integer in these messages, which is a big-endian integer of the size of the
/// contract's uint256.
inline constexpr size_t INTEGER_SIZE = 32;

/// Holds the start of every message here: the chain id of the network's L2 (its
/// ETHEREUM_CHAIN_ID) as a big-endian integer of INTEGER_SIZE bytes, followed by the 20-byte
/// address of the network's rewards contract (its ETHEREUM_REWARDS_CONTRACT).
using contract_prefix_t = std::array<uint8_t, INTEGER_SIZE + sizeof(eth::address)>;

/// Returns the start of every message on `nettype` (see contract_prefix_t).
contract_prefix_t contract_prefix(cryptonote::network_type nettype);

/// Returns the message that the network signs, under REWARDS_DST, to allow `recipient` to claim
/// rewards up to the lifetime totals `balances` from `nettype`'s rewards contract: the contract
/// prefix, the 20-byte recipient address, then for each balance, in the order given (which must be
/// ascending by token address, as the contract requires), the 20-byte token address and the amount
/// as a big-endian integer of INTEGER_SIZE bytes.
std::vector<uint8_t> rewards_message(
        cryptonote::network_type nettype,
        const eth::address& recipient,
        std::span<const cryptonote::claim_balance> balances);

/// Holds an exit or liquidation message.
using removal_message_t = std::array<
        uint8_t,
        sizeof(contract_prefix_t) + sizeof(crypto::ed25519_public_key) + INTEGER_SIZE>;

/// Returns the message that the network signs, under EXIT_DST or LIQUIDATE_DST, to remove the
/// node with Ed25519 pubkey `sn_pubkey` from `nettype`'s rewards contract by an exit or a
/// liquidation, made at unix time `timestamp`: the contract prefix, the 32-byte Ed25519 pubkey and
/// the timestamp as a big-endian integer of INTEGER_SIZE bytes.
removal_message_t removal_message(
        cryptonote::network_type nettype,
        const crypto::ed25519_public_key& sn_pubkey,
        uint64_t timestamp);

}  // namespace bls381_signing
