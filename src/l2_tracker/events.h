#pragma once
#include <compare>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "common/formattable.h"
#include "common/uint128.h"
#include "common/uint128_format.h"
#include "common/util.h"
#include "crypto/crypto.h"
#include "crypto/eth.h"
#include "cryptonote_basic/txtypes.h"
#include "serialization/optional.h"

using namespace std::literals;

namespace eth::event {

// The base of every L2 event: the height of the L2 block whose logs it came from.
struct L2StateChange {
    uint64_t l2_height;

    std::strong_ordering operator<=>(const L2StateChange&) const = default;

  protected:
    explicit L2StateChange(uint64_t l2_height) : l2_height{l2_height} {}
};

// The base of the events from before the rewards contract switched to BLS12-381 keys, whose
// serialized form includes the L2 chain ID.  These events are in the chain's history, so their
// serialized form must never change.
struct LegacyL2StateChange : L2StateChange {
    uint64_t chain_id;

    std::strong_ordering operator<=>(const LegacyL2StateChange&) const = default;

  protected:
    LegacyL2StateChange(uint64_t chain_id, uint64_t l2_height) :
            L2StateChange{l2_height}, chain_id{chain_id} {}

    // Serializes the fields that begin the original exit request, exit, staking requirement and
    // purge events: a version value, the L2 chain ID and the L2 height.  The version has always
    // been written as 0 and nothing reads it, and the chain ID is the same in every event of a
    // network. Both are still written, and the version is skipped when reading, so that the
    // serialized form of those events does not change.  A new event must not use this.
    template <class Archive>
    void serialize_legacy_base_fields(Archive& ar) {
        uint8_t version = 0;
        field_varint(ar, "version", version);
        field_varint(ar, "chain_id", chain_id);
        field_varint(ar, "l2_height", l2_height);
    }
};

// A contributor to a registered service node: the address that staked, the address that rewards
// are paid to, and the amount staked.
struct Contributor {
    eth::address address;
    eth::address beneficiary;
    oxen::uint128 amount;

    auto operator<=>(const Contributor& o) const = default;

  protected:
    // Serializes the fields of a contributor.  The beneficiary is only written when it differs from
    // the address.
    template <class Archive>
    void serialize_fields(Archive& ar) {
        field(ar, "address", address);

        std::optional<eth::address> serialized_beneficiary;
        if (Archive::is_serializer && beneficiary != address)
            serialized_beneficiary = beneficiary;
        field(ar, "beneficiary", serialized_beneficiary);
        if (Archive::is_deserializer)
            beneficiary = serialized_beneficiary ? *serialized_beneficiary : address;

        field_varint(ar, "amount", amount);
    }
};

// A contributor as serialized in a NewServiceNodeV2 event, which begins with a version value.
struct ContributorV2 : Contributor {
    enum class Version {
        version_invalid,
        version_0,
        _count,
    };

    auto operator<=>(const ContributorV2& o) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        auto version = tools::enum_top<Version>;
        field_varint(ar, "version", version, [](auto v) {
            return v > Version::version_invalid && v < Version::_count;
        });
        serialize_fields(ar);
    }
};

struct NewServiceNodeV2 : LegacyL2StateChange {
    enum class Version { invalid = -1, v0, _count };
    Version version = Version::v0;
    crypto::public_key sn_pubkey = crypto::null<crypto::public_key>;
    bls_public_key bls_pubkey = crypto::null<bls_public_key>;
    crypto::ed25519_signature ed_signature = crypto::null<crypto::ed25519_signature>;
    uint64_t fee = 0;
    std::vector<ContributorV2> contributors;

    explicit NewServiceNodeV2(uint64_t chain_id = 0, uint64_t l2_height = 0) :
            LegacyL2StateChange{chain_id, l2_height} {}

    std::string to_string() const {
        return "{} [sn_pubkey={}, bls_pubkey={}]"_format(description, sn_pubkey, bls_pubkey);
    }

    template <class Archive>
    void serialize_object(Archive& ar) {
        field_varint(ar, "version", version);
        field_varint(ar, "chain_id", chain_id);
        field_varint(ar, "l2_height", l2_height);
        field(ar, "service_node_pubkey", sn_pubkey);
        field(ar, "bls_pubkey", bls_pubkey);
        field(ar, "signature", ed_signature);
        field_varint(ar, "fee", fee);
        field(ar, "contributors", contributors);
    }

    std::strong_ordering operator<=>(const NewServiceNodeV2& o) const = default;

    static constexpr cryptonote::txtype txtype = cryptonote::txtype::ethereum_new_service_node_v2;
    static constexpr std::string_view description = "new SNv2"sv;
};

struct ServiceNodeExitRequest : LegacyL2StateChange {
    bls_public_key bls_pubkey = crypto::null<bls_public_key>;

    explicit ServiceNodeExitRequest(uint64_t chain_id = 0, uint64_t l2_height = 0) :
            LegacyL2StateChange{chain_id, l2_height} {}

    std::string to_string() const { return "{} [bls_pubkey={}]"_format(description, bls_pubkey); }

  public:
    std::strong_ordering operator<=>(const ServiceNodeExitRequest& o) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        serialize_legacy_base_fields(ar);
        field(ar, "bls_pubkey", bls_pubkey);
    }

    static constexpr cryptonote::txtype txtype =
            cryptonote::txtype::ethereum_service_node_exit_request;
    static constexpr std::string_view description = "SN exit request"sv;
};

struct ServiceNodeExit : LegacyL2StateChange {
    bls_public_key bls_pubkey = crypto::null<bls_public_key>;
    oxen::uint128 returned_amount;

    explicit ServiceNodeExit(uint64_t chain_id = 0, uint64_t l2_height = 0) :
            LegacyL2StateChange{chain_id, l2_height} {}

    std::string to_string() const {
        return "{} [bls_pubkey={}, returned={}]"_format(description, bls_pubkey, returned_amount);
    }

    std::strong_ordering operator<=>(const ServiceNodeExit& o) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        serialize_legacy_base_fields(ar);
        field(ar, "bls_pubkey", bls_pubkey);
        field_varint(ar, "returned_amount", returned_amount);
    }

    static constexpr cryptonote::txtype txtype = cryptonote::txtype::ethereum_service_node_exit;
    static constexpr std::string_view description = "SN exit"sv;
};

struct StakingRequirementUpdated : LegacyL2StateChange {
    uint64_t staking_requirement = 0;

    explicit StakingRequirementUpdated(uint64_t chain_id = 0, uint64_t l2_height = 0) :
            LegacyL2StateChange{chain_id, l2_height} {}

    std::string to_string() const { return "{} [{}]"_format(description, staking_requirement); }

    std::strong_ordering operator<=>(const StakingRequirementUpdated& o) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        serialize_legacy_base_fields(ar);
        field_varint(ar, "staking_requirement", staking_requirement);
    }

    static constexpr cryptonote::txtype txtype =
            cryptonote::txtype::ethereum_staking_requirement_updated;
    static constexpr std::string_view description = "staking requirement update"sv;
};

// This "event" isn't directly emitted by the contract, but rather is an implied event generated by
// oxend nodes in response to observing that the contract is missing service nodes that are
// registered on the oxend side but should not be.  `l2_height` will be the height of the list fetch
// at which the absence was apparent.
//
// Note that this is an exceptional case to deal with a major L2 disruption or contract state
// problem: in normal operation it should never be hit.
//
struct ServiceNodePurge : LegacyL2StateChange {
    bls_public_key bls_pubkey = crypto::null<bls_public_key>;

    explicit ServiceNodePurge(uint64_t chain_id = 0, uint64_t l2_height = 0) :
            LegacyL2StateChange{chain_id, l2_height} {}

    std::string to_string() const { return "{} [{}]"_format(description, bls_pubkey); }

    std::strong_ordering operator<=>(const ServiceNodePurge&) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        serialize_legacy_base_fields(ar);
        field(ar, "bls_pubkey", bls_pubkey);
    }

    static constexpr cryptonote::txtype txtype =
            cryptonote::txtype::ethereum_purge_missing_service_node;
    static constexpr std::string_view description = "purge missing service node"sv;
};

// The events below are new in HF23: those of the rewards contract's switch from BN254 to BLS12-381
// keys, the events that it emits after the switch, and pool rate votes.  None of them serializes a
// version value or the L2 chain ID: each is a new transaction type, so a change to one would be
// another new type.

// A contributor as serialized in a NewServiceNodeV3 event.
struct ContributorV3 : Contributor {
    auto operator<=>(const ContributorV3& o) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        serialize_fields(ar);
    }
};

// A registration of a node with a BLS12-381 key, staked in the token that it names (SESH or the new
// token), which the contract emits (as NewServiceNodeV3) in place of NewServiceNodeV2 once it has
// switched to BLS12-381; only valid from HF23 (feature::STAKE_CURRENCIES).  The Ed25519 signature
// is of the message that bls381_registration::make_ed25519_v2_message builds from the node's pubkey
// and BLS12-381 key.
struct NewServiceNodeV3 : L2StateChange {
    eth::address staking_token = crypto::null<eth::address>;
    crypto::public_key sn_pubkey = crypto::null<crypto::public_key>;
    bls381_public_key bls381_pubkey = crypto::null<bls381_public_key>;
    crypto::ed25519_signature ed_signature = crypto::null<crypto::ed25519_signature>;
    uint64_t fee = 0;
    std::vector<ContributorV3> contributors;

    explicit NewServiceNodeV3(uint64_t l2_height = 0) : L2StateChange{l2_height} {}

    std::string to_string() const {
        return "{} [sn_pubkey={}, bls381_pubkey={}, staking_token={}]"_format(
                description, sn_pubkey, bls381_pubkey, staking_token);
    }

    std::strong_ordering operator<=>(const NewServiceNodeV3& o) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        field_varint(ar, "l2_height", l2_height);
        field(ar, "staking_token", staking_token);
        field(ar, "service_node_pubkey", sn_pubkey);
        field(ar, "bls381_pubkey", bls381_pubkey);
        field(ar, "signature", ed_signature);
        field_varint(ar, "fee", fee);
        field(ar, "contributors", contributors);
    }

    static constexpr cryptonote::txtype txtype = cryptonote::txtype::ethereum_new_service_node_v3;
    static constexpr std::string_view description = "new SNv3"sv;
};

// An exit request, which the contract emits (as ServiceNodeExitRequestV2) in place of
// ServiceNodeExitRequest once it has switched to BLS12-381.
struct ServiceNodeExitRequestV2 : L2StateChange {
    crypto::public_key sn_pubkey = crypto::null<crypto::public_key>;

    explicit ServiceNodeExitRequestV2(uint64_t l2_height = 0) : L2StateChange{l2_height} {}

    std::string to_string() const { return "{} [sn_pubkey={}]"_format(description, sn_pubkey); }

    std::strong_ordering operator<=>(const ServiceNodeExitRequestV2& o) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        field_varint(ar, "l2_height", l2_height);
        field(ar, "service_node_pubkey", sn_pubkey);
    }

    static constexpr cryptonote::txtype txtype =
            cryptonote::txtype::ethereum_service_node_exit_request_v2;
    static constexpr std::string_view description = "SN exit request v2"sv;
};

// The removal of a node from the contract by an exit or a liquidation, which the contract emits (as
// ServiceNodeExitV2) in place of ServiceNodeExit once it has switched to BLS12-381.
struct ServiceNodeExitV2 : L2StateChange {
    crypto::public_key sn_pubkey = crypto::null<crypto::public_key>;
    oxen::uint128 returned_amount;

    explicit ServiceNodeExitV2(uint64_t l2_height = 0) : L2StateChange{l2_height} {}

    std::string to_string() const {
        return "{} [sn_pubkey={}, returned={}]"_format(description, sn_pubkey, returned_amount);
    }

    std::strong_ordering operator<=>(const ServiceNodeExitV2& o) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        field_varint(ar, "l2_height", l2_height);
        field(ar, "service_node_pubkey", sn_pubkey);
        field_varint(ar, "returned_amount", returned_amount);
    }

    static constexpr cryptonote::txtype txtype = cryptonote::txtype::ethereum_service_node_exit_v2;
    static constexpr std::string_view description = "SN exit v2"sv;
};

// The purge of a node that is registered in oxend but missing from the contract (see
// ServiceNodePurge), which oxend generates from feature::BLS381_EVENTS in place of
// ServiceNodePurge, identifying the node by its pubkey rather than by its BN254 key.
struct ServiceNodePurgeV2 : L2StateChange {
    crypto::public_key sn_pubkey = crypto::null<crypto::public_key>;

    explicit ServiceNodePurgeV2(uint64_t l2_height = 0) : L2StateChange{l2_height} {}

    std::string to_string() const { return "{} [{}]"_format(description, sn_pubkey); }

    std::strong_ordering operator<=>(const ServiceNodePurgeV2&) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        field_varint(ar, "l2_height", l2_height);
        field(ar, "service_node_pubkey", sn_pubkey);
    }

    static constexpr cryptonote::txtype txtype =
            cryptonote::txtype::ethereum_purge_missing_service_node_v2;
    static constexpr std::string_view description = "purge missing service node v2"sv;
};

// One of the keys of a BLS381PubkeysLoaded event: a node's pubkey and its BLS12-381 key.
struct BLS381LoadedPubkey {
    crypto::public_key sn_pubkey = crypto::null<crypto::public_key>;
    bls381_public_key bls381_pubkey = crypto::null<bls381_public_key>;

    std::strong_ordering operator<=>(const BLS381LoadedPubkey&) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        field(ar, "service_node_pubkey", sn_pubkey);
        field(ar, "bls381_pubkey", bls381_pubkey);
    }
};

// The contract owner's loading of nodes' BLS12-381 keys into the contract, in the order given:
// when a node appears more than once, its last key is the one that took effect.
struct BLS381PubkeysLoaded : L2StateChange {
    std::vector<BLS381LoadedPubkey> pubkeys;

    explicit BLS381PubkeysLoaded(uint64_t l2_height = 0) : L2StateChange{l2_height} {}

    std::string to_string() const { return "{} [{} keys]"_format(description, pubkeys.size()); }

    std::strong_ordering operator<=>(const BLS381PubkeysLoaded&) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        field_varint(ar, "l2_height", l2_height);
        field(ar, "pubkeys", pubkeys);
    }

    static constexpr cryptonote::txtype txtype = cryptonote::txtype::ethereum_bls381_pubkeys_loaded;
    static constexpr std::string_view description = "BLS12-381 pubkeys loaded"sv;
};

// The contract's switch from BN254 to BLS12-381 keys.  `total_nodes` is the number of nodes in the
// contract when it emitted the event.
struct BLS381Activated : L2StateChange {
    uint64_t total_nodes = 0;

    explicit BLS381Activated(uint64_t l2_height = 0) : L2StateChange{l2_height} {}

    std::string to_string() const { return "{} [{} nodes]"_format(description, total_nodes); }

    std::strong_ordering operator<=>(const BLS381Activated&) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        field_varint(ar, "l2_height", l2_height);
        field_varint(ar, "total_nodes", total_nodes);
    }

    static constexpr cryptonote::txtype txtype = cryptonote::txtype::ethereum_bls381_activated;
    static constexpr std::string_view description = "BLS12-381 activated"sv;
};

// Not emitted by the contract either: from HF23 a block producer proposes, in a transaction of its
// own making, that a currency's reward rate become `rate` (atomic units per block), which the
// network then votes on.  A token oxend doesn't have yet becomes a new reward currency if the vote
// passes (so a vote of 0 for one isn't valid: see cryptonote::rate_vote_valid).  `l2_height` is the
// block's l2_height, whose slot's pool reading the proposal is of.
struct PoolRateVote : L2StateChange {
    eth::address token = crypto::null<eth::address>;
    oxen::uint128 rate;

    explicit PoolRateVote(uint64_t l2_height = 0) : L2StateChange{l2_height} {}

    std::string to_string() const {
        return "{} [token={}, rate={}]"_format(description, token, rate);
    }

    std::strong_ordering operator<=>(const PoolRateVote&) const = default;

    template <class Archive>
    void serialize_object(Archive& ar) {
        field_varint(ar, "l2_height", l2_height);
        field(ar, "token", token);
        field_varint(ar, "rate", rate);
    }

    static constexpr cryptonote::txtype txtype = cryptonote::txtype::ethereum_pool_rate_vote;
    static constexpr std::string_view description = "pool rate vote"sv;
};

using StateChangeVariant = std::variant<
        std::monostate,
        NewServiceNodeV2,
        ServiceNodeExitRequest,
        ServiceNodeExit,
        StakingRequirementUpdated,
        ServiceNodePurge,
        NewServiceNodeV3,
        ServiceNodeExitRequestV2,
        ServiceNodeExitV2,
        ServiceNodePurgeV2,
        BLS381PubkeysLoaded,
        BLS381Activated,
        PoolRateVote>;

}  // namespace eth::event

template <std::derived_from<eth::event::L2StateChange> T>
inline constexpr bool ::formattable::via_to_string<T> = true;
