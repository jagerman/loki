#include <gtest/gtest.h>
#include <oxenc/bt_serialize.h>
#include <oxenc/hex.h>
#include <sodium/crypto_sign_ed25519.h>

#include <map>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

#include "../rewards_db_test.h"
#include "bls/bls381.h"
#include "bls/bls381_signing.h"
#include "bls/bls_aggregator.h"
#include "common/guts.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_core/bls381_registration.h"
#include "fakechain_forks.h"
#include "oxend_bls381_localdev_fixture.h"
#include "rpc/core_rpc_server.h"

using namespace std::literals;

namespace {

using cryptonote::network_type;
using eth::bls381_scheme;
using eth::bls_exit_type;
using eth::bn254_scheme;
using service_nodes::service_node_address;
using service_nodes::service_node_keys;

constexpr auto NETTYPE = network_type::LOCALDEV;
const auto TOKEN =
        tools::make_from_hex_guts<eth::address>("2222222222222222222222222222222222222222"sv);

template <typename Bytes>
std::string hex(const Bytes& b) {
    return oxenc::to_hex(b.begin(), b.end());
}

// Returns the keys of a node whose Ed25519 seed is 32 copies of `seed_byte`, as the fixture's
// generator makes them; `bn254` also gives the node a random BN254 key.
service_node_keys make_keys(unsigned char seed_byte, bool bn254 = false) {
    std::array<unsigned char, crypto_sign_ed25519_SEEDBYTES> seed;
    seed.fill(seed_byte);
    service_node_keys keys;
    crypto_sign_ed25519_seed_keypair(keys.pub_ed25519.data(), keys.key_ed25519.data(), seed.data());
    std::memcpy(keys.pub.data(), keys.pub_ed25519.data(), keys.pub.size());
    keys.key_bls381 = eth::bls381::derive_from_ed25519(keys.key_ed25519);
    keys.pub_bls381 = eth::bls381::get_pubkey(keys.key_bls381);
    if (bn254) {
        keys.key_bls = eth::generate_bls_key();
        keys.pub_bls = eth::get_pubkey(keys.key_bls);
    }
    return keys;
}

// A service node of the mock network, and how it answers.
struct mock_node {
    service_node_keys keys;
    service_node_address addr;
    enum class behaviour { sign, fail, sign_with_other_key } how = behaviour::sign;
};

// The network of service nodes that the aggregator asks, with each node answering at once (from
// within request()) as a real node would: by signing with the node's own code (sign_reward_reply,
// sign_rewards_balances_reply or sign_exit_reply) the values in the request on `nettype`, with the
// amount `reward_amount` or the balances `reward_balances` for every rewards request.
template <eth::bls_scheme S>
struct mock_network : eth::signer_network {
    network_type nettype = NETTYPE;
    std::vector<mock_node> nodes;
    uint64_t reward_amount = 0;
    std::vector<cryptonote::claim_balance> reward_balances;
    std::vector<crypto::public_key> asked;
    service_node_keys other_keys = make_keys(0x99, true);

    mock_node& add(
            const service_node_keys& keys,
            mock_node::behaviour how = mock_node::behaviour::sign,
            bool registered = true,
            std::optional<eth::bls381_public_key> recorded = std::nullopt) {
        auto& n = nodes.emplace_back();
        n.keys = keys;
        n.how = how;
        n.addr.sn_pubkey = keys.pub;
        n.addr.bls_pubkey = keys.pub_bls;
        n.addr.bls381_pubkey = recorded.value_or(keys.pub_bls381);
        n.addr.registered = registered;
        return n;
    }

    std::vector<service_node_address> reachable_nodes() override {
        std::vector<service_node_address> result;
        for (const auto& n : nodes)
            result.push_back(n.addr);
        return result;
    }

    void request(
            const service_node_address& node,
            const std::string& endpoint,
            const std::string& body,
            std::function<void(bool, std::vector<std::string>)> reply) override {
        asked.push_back(node.sn_pubkey);
        const auto& n = *std::find_if(nodes.begin(), nodes.end(), [&](const auto& n) {
            return n.addr.sn_pubkey == node.sn_pubkey;
        });
        if (n.how == mock_node::behaviour::fail)
            return reply(false, {"TIMEOUT"s});
        const auto& keys = n.how == mock_node::behaviour::sign ? n.keys : other_keys;

        oxenc::bt_dict_consumer d{body};
        std::string data;
        if (endpoint == "{}.get_rewards"_format(S::omq_category) ||
            endpoint == "{}.get_rewards_balances"_format(S::omq_category)) {
            auto addr = tools::make_from_guts<eth::address>(d.require<std::string_view>("address"));
            auto height = d.require<uint64_t>("height");
            if constexpr (eth::signs_single_rewards<S>)
                data = eth::sign_reward_reply<S>(keys, nettype, addr, reward_amount, height);
            else
                data = eth::sign_rewards_balances_reply<S>(
                        keys, nettype, addr, reward_balances, height);
        } else {
            auto subject = tools::make_from_guts<typename S::exit_subject>(
                    d.require<std::string_view>(S::exit_subject_field));
            auto timestamp = d.require<uint64_t>("timestamp");
            auto type = endpoint == "{}.get_liquidation"_format(S::omq_category)
                              ? bls_exit_type::liquidate
                              : bls_exit_type::normal;
            data = eth::sign_exit_reply<S>(keys, nettype, type, subject, timestamp);
        }
        reply(true, {"200"s, std::move(data)});
    }
};

// Asks `net` to sign `claim`, as bls_aggregator::request_rewards does, with each node finding the
// claim's amount or balances as its own, and returns the result and the number of nodes asked.
template <eth::bls_scheme S>
std::pair<std::shared_ptr<eth::rewards_response<S>>, size_t> request_claim(
        mock_network<S>& net, const eth::rewards_response<S>& claim) {
    net.reward_amount = claim.amount;
    net.reward_balances = claim.balances;
    auto request = std::make_shared<eth::rewards_response<S>>(claim);
    oxenc::bt_dict_producer d;
    d.append("address", tools::view_guts(claim.addr));
    d.append("height", claim.height);

    std::shared_ptr<eth::rewards_response<S>> result;
    size_t asked = 0;
    eth::request_signatures<eth::rewards_response<S>>(
            net,
            "{}.{}"_format(
                    S::omq_category,
                    eth::signs_single_rewards<S> ? "get_rewards" : "get_rewards_balances"),
            std::move(d).str(),
            request,
            S::reward_domain(net.nettype),
            eth::parse_reward_reply<S>,
            [&](std::shared_ptr<eth::rewards_response<S>> r, size_t n) {
                result = std::move(r);
                asked = n;
            });
    return {result, asked};
}

// Asks `net` to sign a claim of `amount` to `addr`: of that SESH amount in BN254, of a balance of
// `amount` in TOKEN in BLS12-381.
template <eth::bls_scheme S>
std::pair<std::shared_ptr<eth::rewards_response<S>>, size_t> request_rewards(
        mock_network<S>& net, const eth::address& addr, uint64_t amount) {
    eth::rewards_response<S> claim;
    claim.addr = addr;
    claim.height = 1234;
    if constexpr (eth::signs_single_rewards<S>) {
        claim.amount = amount;
        claim.message = S::reward_message(net.nettype, addr, amount);
    } else {
        claim.balances = {{TOKEN, amount}};
        claim.message = S::rewards_balances_message(net.nettype, addr, claim.balances);
    }
    return request_claim(net, claim);
}

// Asks `net` to sign the exit or liquidation of `subject`, as bls_aggregator::request_exit does.
template <eth::bls_scheme S>
std::shared_ptr<eth::exit_response<S>> request_exit(
        mock_network<S>& net,
        bls_exit_type type,
        const typename S::exit_subject& subject,
        uint64_t timestamp) {
    auto request = std::make_shared<eth::exit_response<S>>();
    request->type = type;
    request->subject = subject;
    request->timestamp = timestamp;
    request->message = S::exit_message(NETTYPE, type, subject, timestamp);
    oxenc::bt_dict_producer d;
    d.append(S::exit_subject_field, tools::view_guts(subject));
    d.append("timestamp", timestamp);

    std::shared_ptr<eth::exit_response<S>> result;
    eth::request_signatures<eth::exit_response<S>>(
            net,
            "{}.{}"_format(
                    S::omq_category,
                    type == bls_exit_type::liquidate ? "get_liquidation" : "get_exit"),
            std::move(d).str(),
            request,
            S::exit_domain(NETTYPE, type),
            eth::parse_exit_reply<S>,
            [&](std::shared_ptr<eth::exit_response<S>> r, size_t) { result = std::move(r); });
    return result;
}

std::vector<eth::contract_node<bls381_scheme>> contract_nodes(
        const std::vector<std::pair<uint64_t, const service_node_keys*>>& nodes) {
    std::vector<eth::contract_node<bls381_scheme>> result;
    for (const auto& [id, keys] : nodes)
        result.push_back({id, keys->pub, keys->pub_bls381});
    return result;
}

eth::bls381_public_key aggregate_of(const std::vector<eth::bls381_public_key>& keys) {
    eth::bls381::pubkey_aggregator agg;
    for (const auto& k : keys)
        agg.add(k);
    return agg.get();
}

// The aggregate pubkeys (X || Y) that the fixture's exit and liquidation signatures verify under:
// of all three nodes, and of the first two.  The fixture does not have them; a contracts-side test
// would check them against `bls381AggregatePubkey()` with all three nodes registered, and with only
// the first two.
constexpr auto FIXTURE_AGGREGATE_ALL =
        "06b32a96850e0363d28ae1ba3ef00a08eb95b5d518e03c1ed219e247a76fc875"
        "cbcd2aef159bca2af7cbca19ef47ffb912970540d48eb2e602c7bf1951864492"
        "c1b1d7ee0d5262a56a58338babefb7d09d75afda03078bce90be1b294d770199"sv;
constexpr auto FIXTURE_AGGREGATE_FIRST_TWO =
        "001e91358ca8af2da78e8df465a09b4c22de7b4a600256ee17067e3499ed5f86"
        "f0dec7d43d0a543b622a199287ab2089029a6f583677caefa7095cbae6cedb27"
        "3426e44672a90b3fe544e77efa9b5a8036da88938a66e5fcde396c0a809bdc73"sv;

const auto RECIPIENT =
        tools::make_from_hex_guts<eth::address>("1111111111111111111111111111111111111111"sv);

class bls_aggregation : public ::testing::Test {
  protected:
    void SetUp() override {
        eth::bad_signers<bls381_scheme>::clear();
        eth::bad_signers<bn254_scheme>::clear();
    }
};

}  // namespace

TEST_F(bls_aggregation, scheme_messages) {
    // Exits and liquidations sign the same message, and are told apart by their tags, which the
    // contract also has (BLS381_EXIT_TAG and BLS381_LIQUIDATE_TAG).
    auto keys = make_keys(1);
    auto removal = bls381_signing::removal_message(NETTYPE, keys.pub_ed25519, 4000000000);
    std::vector<uint8_t> expected{removal.begin(), removal.end()};
    EXPECT_EQ(
            bls381_scheme::exit_message(NETTYPE, bls_exit_type::normal, keys.pub, 4000000000),
            expected);
    EXPECT_EQ(
            bls381_scheme::exit_message(NETTYPE, bls_exit_type::liquidate, keys.pub, 4000000000),
            expected);
    EXPECT_EQ(
            bls381_scheme::exit_domain(NETTYPE, bls_exit_type::normal).dst,
            bls381_signing::EXIT_DST);
    EXPECT_EQ(
            bls381_scheme::exit_domain(NETTYPE, bls_exit_type::liquidate).dst,
            bls381_signing::LIQUIDATE_DST);
    EXPECT_EQ(bls381_scheme::reward_domain(NETTYPE).dst, bls381_signing::REWARDS_DST);
    const std::vector<cryptonote::claim_balance> balances{{TOKEN, 5}};
    EXPECT_EQ(
            bls381_scheme::rewards_balances_message(NETTYPE, RECIPIENT, balances),
            bls381_signing::rewards_message(NETTYPE, RECIPIENT, balances));
}

TEST_F(bls_aggregation, contract_fixture) {
    auto fixture = nlohmann::json::parse(OXEND_BLS381_LOCALDEV_FIXTURE);
    auto unhex = [](const nlohmann::json& v) {
        auto s = v.get<std::string>();
        EXPECT_TRUE(s.starts_with("0x"));
        return s.substr(2);
    };
    const auto& config = cryptonote::get_config(NETTYPE);
    EXPECT_EQ(fixture["chainId"].get<uint64_t>(), config.ETHEREUM_CHAIN_ID);
    EXPECT_EQ(fixture["rewardsContract"].get<std::string>(), config.ETHEREUM_REWARDS_CONTRACT);

    const std::vector<service_node_keys> keys{make_keys(0x42), make_keys(0x43), make_keys(0x44)};
    auto op = tools::make_from_hex_guts<eth::address>(unhex(fixture["operator"]));
    ASSERT_EQ(fixture["nodes"].size(), keys.size());
    for (size_t i = 0; i < keys.size(); i++) {
        const auto& node = fixture["nodes"][i];
        auto reg = bls381_registration::sign(NETTYPE, keys[i], op);
        EXPECT_EQ(hex(keys[i].pub_ed25519), unhex(node["ed25519Pubkey"]));
        EXPECT_EQ(hex(reg.pubkey), unhex(node["bls381Pubkey"]));
        EXPECT_EQ(hex(reg.proof_of_possession), unhex(node["proofOfPossession"]));
        EXPECT_EQ(hex(reg.ed_signature_v2), unhex(node["ed25519SignatureV2"]));
    }

    // In the contract's tests the nodes are registered in this order, and so get IDs 1, 2 and 3.
    auto contract = contract_nodes({{1, &keys[0]}, {2, &keys[1]}, {3, &keys[2]}});

    // The fixture's `reward` values are of a claim of a single amount, which BLS12-381 claims no
    // longer are, and so are not checked.
    //
    // TODO: check a claim of reward balances once the contract's fixture has one.

    auto timestamp = fixture["timestamp"].get<uint64_t>();
    {
        mock_network<bls381_scheme> net;
        for (const auto& k : keys)
            net.add(k);
        auto result = request_exit(net, bls_exit_type::normal, keys[2].pub, timestamp);
        auto sig = eth::match_contract<bls381_scheme>(*result, contract);
        EXPECT_TRUE(sig.non_signer_ids.empty());
        EXPECT_EQ(
                hex(eth::bls381::uncompress(sig.signature)),
                unhex(fixture["exitThirdSignedByAll"]));
        EXPECT_EQ(hex(eth::bls381::uncompress(sig.aggregate_pubkey)), FIXTURE_AGGREGATE_ALL);
    }
    {
        // By the liquidation, the third node has exited the contract, which only has the first two.
        mock_network<bls381_scheme> net;
        net.add(keys[0]);
        net.add(keys[1]);
        auto result = request_exit(net, bls_exit_type::liquidate, keys[1].pub, timestamp);
        auto sig = eth::match_contract<bls381_scheme>(
                *result, contract_nodes({{1, &keys[0]}, {2, &keys[1]}}));
        EXPECT_TRUE(sig.non_signer_ids.empty());
        EXPECT_EQ(
                hex(eth::bls381::uncompress(sig.signature)),
                unhex(fixture["liquidateSecondSignedByFirstTwo"]));
        EXPECT_EQ(hex(eth::bls381::uncompress(sig.aggregate_pubkey)), FIXTURE_AGGREGATE_FIRST_TWO);
    }
}

TEST_F(bls_aggregation, signers) {
    const std::vector<service_node_keys> keys{
            make_keys(1), make_keys(2), make_keys(3), make_keys(4), make_keys(5), make_keys(6)};

    // All sign.
    {
        mock_network<bls381_scheme> net;
        for (size_t i = 0; i < 3; i++)
            net.add(keys[i]);
        auto [result, asked] = request_rewards(net, RECIPIENT, 1000);
        EXPECT_EQ(asked, 3);
        EXPECT_EQ(result->signatures.size(), 3);
        EXPECT_EQ(
                result->aggregate_pubkey,
                aggregate_of({keys[0].pub_bls381, keys[1].pub_bls381, keys[2].pub_bls381}));
        EXPECT_TRUE(eth::bls381::verify(
                result->signature,
                result->aggregate_pubkey,
                result->message,
                bls381_signing::REWARDS_DST));
    }

    // One does not respond, one signs with the wrong key, a registered node without a recorded key
    // and a recently removed node are not asked.
    {
        mock_network<bls381_scheme> net;
        net.add(keys[0]);
        net.add(keys[1], mock_node::behaviour::fail);
        net.add(keys[2], mock_node::behaviour::sign_with_other_key);
        net.add(keys[3], mock_node::behaviour::sign, true, eth::bls381_public_key{});
        net.add(keys[4], mock_node::behaviour::sign, false);
        net.add(keys[5]);
        auto [result, asked] = request_rewards(net, RECIPIENT, 1000);
        EXPECT_EQ(asked, 4);
        EXPECT_EQ(
                net.asked,
                (std::vector<crypto::public_key>{
                        keys[0].pub, keys[1].pub, keys[2].pub, keys[5].pub}));
        EXPECT_EQ(result->signatures.size(), 2);
        EXPECT_TRUE(result->signatures.count(keys[0].pub));
        EXPECT_TRUE(result->signatures.count(keys[5].pub));
        EXPECT_EQ(result->aggregate_pubkey, aggregate_of({keys[0].pub_bls381, keys[5].pub_bls381}));
        EXPECT_TRUE(eth::bls381::verify(
                result->signature,
                result->aggregate_pubkey,
                result->message,
                bls381_signing::REWARDS_DST));
        EXPECT_TRUE(eth::bad_signers<bls381_scheme>::contains(keys[2].pub));
        EXPECT_FALSE(eth::bad_signers<bls381_scheme>::contains(keys[1].pub));

        // The bad signer is not asked again while it is remembered.
        net.asked.clear();
        request_rewards(net, RECIPIENT, 1000);
        EXPECT_EQ(
                net.asked,
                (std::vector<crypto::public_key>{keys[0].pub, keys[1].pub, keys[5].pub}));
    }

    // Nobody signs.
    {
        mock_network<bls381_scheme> net;
        net.add(keys[0], mock_node::behaviour::fail);
        auto [result, asked] = request_rewards(net, RECIPIENT, 1000);
        EXPECT_TRUE(result->signatures.empty());
        EXPECT_FALSE(result->signature);
    }
}

TEST_F(bls_aggregation, bn254_signers) {
    // The same aggregation, with BN254 keys and signatures.
    const std::vector<service_node_keys> keys{
            make_keys(1, true), make_keys(2, true), make_keys(3, true)};
    mock_network<bn254_scheme> net;
    net.add(keys[0]);
    net.add(keys[1], mock_node::behaviour::sign_with_other_key);
    net.add(keys[2]);
    auto [result, asked] = request_rewards(net, RECIPIENT, 1000);
    EXPECT_EQ(asked, 3);
    EXPECT_EQ(result->signatures.size(), 2);
    EXPECT_TRUE(eth::verify(NETTYPE, result->signature, result->aggregate_pubkey, result->message));
    EXPECT_TRUE(eth::bad_signers<bn254_scheme>::contains(keys[1].pub));

    // The BN254 contract list has only keys: a signer counts if its key is in the list, and a
    // signature from a key that is not is removed, as before.
    std::vector<eth::contract_node<bn254_scheme>> contract{
            {7, keys[0].pub_bls, keys[0].pub_bls}, {8, keys[1].pub_bls, keys[1].pub_bls}};
    auto sig = eth::match_contract<bn254_scheme>(*result, contract);
    EXPECT_EQ(sig.non_signer_ids, std::vector<uint64_t>{8});
    EXPECT_EQ(sig.aggregate_pubkey, keys[0].pub_bls);
    EXPECT_TRUE(eth::verify(NETTYPE, sig.signature, sig.aggregate_pubkey, result->message));
}

TEST_F(bls_aggregation, contract_matching) {
    const std::vector<service_node_keys> keys{
            make_keys(1), make_keys(2), make_keys(3), make_keys(4), make_keys(5)};
    mock_network<bls381_scheme> net;
    for (const auto& k : keys)
        net.add(k);
    auto result = request_exit(net, bls_exit_type::liquidate, keys[0].pub, 4000000000);
    ASSERT_EQ(result->signatures.size(), 5);

    // The contract has keys[0] and keys[1] as oxend does; keys[2] with a different key from the
    // one oxend has recorded (and verified its signature under); keys[3] not at all; and a node
    // that did not sign.
    auto stranger = make_keys(9);
    std::vector<eth::contract_node<bls381_scheme>> contract{
            {11, keys[0].pub, keys[0].pub_bls381},
            {12, keys[1].pub, keys[1].pub_bls381},
            {13, keys[2].pub, stranger.pub_bls381},
            {14, stranger.pub, keys[3].pub_bls381},
            {15, keys[4].pub, keys[4].pub_bls381},
            {16, make_keys(10).pub, make_keys(10).pub_bls381}};
    auto sig = eth::match_contract<bls381_scheme>(*result, contract);
    EXPECT_EQ(sig.non_signer_ids, (std::vector<uint64_t>{13, 14, 16}));

    // keys[2] and keys[3] are taken out of the aggregate.
    EXPECT_EQ(
            sig.aggregate_pubkey,
            aggregate_of({keys[0].pub_bls381, keys[1].pub_bls381, keys[4].pub_bls381}));
    EXPECT_TRUE(eth::bls381::verify(
            sig.signature, sig.aggregate_pubkey, result->message, bls381_signing::LIQUIDATE_DST));

    // As the contract computes it: the aggregate of all its keys less those of the non-signers.
    eth::bls381::pubkey_aggregator contract_agg;
    for (const auto& node : contract)
        contract_agg.add(node.pubkey);
    for (const auto& node : contract)
        if (std::find(sig.non_signer_ids.begin(), sig.non_signer_ids.end(), node.id) !=
            sig.non_signer_ids.end())
            contract_agg.subtract(node.pubkey);
    EXPECT_EQ(sig.aggregate_pubkey, contract_agg.get());

    // With nothing to take out, the aggregate is unchanged.
    auto all = eth::match_contract<bls381_scheme>(
            *result,
            std::vector<eth::contract_node<bls381_scheme>>{
                    {1, keys[0].pub, keys[0].pub_bls381},
                    {2, keys[1].pub, keys[1].pub_bls381},
                    {3, keys[2].pub, keys[2].pub_bls381},
                    {4, keys[3].pub, keys[3].pub_bls381},
                    {5, keys[4].pub, keys[4].pub_bls381}});
    EXPECT_TRUE(all.non_signer_ids.empty());
    EXPECT_EQ(all.signature, result->signature);
    EXPECT_EQ(all.aggregate_pubkey, result->aggregate_pubkey);

    // No signature from a node in the contract is an error.
    EXPECT_THROW(
            eth::match_contract<bls381_scheme>(
                    *result,
                    std::vector<eth::contract_node<bls381_scheme>>{
                            {1, stranger.pub, stranger.pub_bls381}}),
            std::runtime_error);
}

TEST_F(bls_aggregation, rpc_signature_fields) {
    const std::vector<service_node_keys> keys{make_keys(1), make_keys(2), make_keys(3)};
    mock_network<bls381_scheme> net;
    net.add(keys[0]);
    net.add(keys[1]);
    auto [result, asked] = request_rewards(net, RECIPIENT, 1000);
    auto sig = eth::match_contract<bls381_scheme>(
            *result, contract_nodes({{1, &keys[0]}, {2, &keys[1]}, {3, &keys[2]}}));

    nlohmann::json response = nlohmann::json::object();
    tools::json_binary_proxy response_hex{response, tools::json_binary_proxy::fmt::hex};
    cryptonote::rpc::set_signature_fields(response, response_hex, result->message, sig);
    EXPECT_EQ(response["message"], hex(result->message));
    EXPECT_EQ(response["aggregate_pubkey"], hex(eth::bls381::uncompress(sig.aggregate_pubkey)));
    EXPECT_EQ(response["aggregate_pubkey"].get<std::string>().size(), 2 * 96);
    EXPECT_EQ(response["signature"], hex(eth::bls381::uncompress(sig.signature)));
    EXPECT_EQ(response["signature"].get<std::string>().size(), 2 * 192);
    EXPECT_EQ(response["non_signer_indices"], nlohmann::json::array({3}));
    EXPECT_EQ(response.size(), 4);

    nlohmann::json bt_response = nlohmann::json::object();
    tools::json_binary_proxy bt_hex{bt_response, tools::json_binary_proxy::fmt::bt};
    cryptonote::rpc::set_signature_fields(bt_response, bt_hex, result->message, sig);
    EXPECT_EQ(
            bt_response["signature"].get<std::string>(),
            tools::view_guts(eth::bls381::uncompress(sig.signature)));
    EXPECT_EQ(bt_response["message"].get<std::string>().size(), result->message.size());
}

// Rewards at heights on both sides of HF23 (HF22 from height 1, HF23 from height 4) of an address
// `a` with SESH and, from height 5, the new token, and of an address with only the new token.
class bls_rewards_claims : public bls_aggregation {
  protected:
    static constexpr auto NET = network_type::FAKECHAIN;
    test::fakechain_forks forks{
            {{cryptonote::hf::hf7, 0, 0, 0},
             {cryptonote::hf::hf22_eth_fixup, 0, 1, 0},
             {cryptonote::hf::hf23_fold, 0, 4, 0}}};
    test::RewardsDBTest rewards{NET, ":memory:"};
    const eth::address sesh =
            tools::make_from_hex_guts<eth::address>(cryptonote::get_config(NET).ETHEREUM_SESH_TOKEN);
    const eth::address new_token =
            tools::make_from_hex_guts<eth::address>(cryptonote::get_config(NET).ETHEREUM_FOLD_TOKEN);
    const oxen::uint128 e18 = 1'000'000'000'000'000'000u;
    const eth::address a =
            tools::make_from_hex_guts<eth::address>("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"sv);
    const eth::address new_token_only =
            tools::make_from_hex_guts<eth::address>("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"sv);

    void SetUp() override {
        bls_aggregation::SetUp();
        // Block 1: `a` earns 70 SESH and has a SESH stake of 30 returned.
        cryptonote::block_payments payments;
        payments[a].amount = cryptonote::reward_money::from_coin(70);
        rewards.add_sn_rewards(cryptonote::hf::hf22_eth_fixup, payments);
        rewards.add_stake_returns({{{a, cryptonote::SESH_INDEX}, {.amount = 30u}}});
        rewards.publish_block();
        // Blocks 2 to 4 (the first of HF23) change nothing.
        for (int i = 0; i < 3; i++)
            rewards.publish_block();
        // Block 5: stakes of the new token are returned to both.
        rewards.add_stake_returns(
                {{{a, cryptonote::FOLD_INDEX}, {.amount = e18 * 2u}},
                 {{new_token_only, cryptonote::FOLD_INDEX}, {.amount = e18 * 5u}}});
        rewards.publish_block();
        ASSERT_EQ(rewards.height, 5u);
        ASSERT_EQ(cryptonote::get_network_version(NET, 3), cryptonote::hf::hf22_eth_fixup);
        ASSERT_EQ(cryptonote::get_network_version(NET, 4), cryptonote::hf::hf23_fold);
    }
};

// A BN254 claim is of the single lifetime SESH amount at every height, in the message that the
// rewards contract's updateRewardsBalance checks: the hash of the reward tag for FAKECHAIN's (which
// are mainnet's) chain id and rewards contract (see BLS.reward_message), the recipient, and the
// amount as a 32-byte big-endian integer.  Across HF23 an address with no activity claims the same.
TEST_F(bls_rewards_claims, bn254_claims_sesh_amount_at_every_hard_fork) {
    const auto expected =
            "8ef21a6f151a224f0b101c51e6e587b27d26c1f4c16e72874221f0102fa68ae7"
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            "0000000000000000000000000000000000000000000000000000000000000064"s;
    for (uint64_t height : {3, 4, 5}) {
        auto claim = eth::rewards_claim<bn254_scheme>(rewards, NET, a, height);
        EXPECT_EQ(claim.amount, 100u) << "at height " << height;
        EXPECT_TRUE(claim.balances.empty()) << "at height " << height;
        EXPECT_EQ(hex(claim.message), expected) << "at height " << height;
    }

    const std::vector<service_node_keys> keys{
            make_keys(1, true), make_keys(2, true), make_keys(3, true)};
    mock_network<bn254_scheme> net;
    net.nettype = NET;
    for (const auto& k : keys)
        net.add(k);
    auto [result, asked] =
            request_claim(net, eth::rewards_claim<bn254_scheme>(rewards, NET, a, 5));
    EXPECT_EQ(result->signatures.size(), 3);
    std::vector<uint8_t> expected_bytes;
    oxenc::from_hex(expected.begin(), expected.end(), std::back_inserter(expected_bytes));
    EXPECT_TRUE(eth::verify(NET, result->signature, result->aggregate_pubkey, expected_bytes));
}

// An address with only the new token has no SESH to claim, which BN254 refuses as it does any
// address with a SESH amount of 0.
TEST_F(bls_rewards_claims, bn254_refuses_new_token_only) {
    EXPECT_THROW(
            eth::rewards_claim<bn254_scheme>(rewards, NET, new_token_only, 5),
            std::invalid_argument);
}

// A BLS12-381 claim is of every currency's balance, at any height.
TEST_F(bls_rewards_claims, bls381_claims_balances) {
    ASSERT_TRUE(std::ranges::lexicographical_compare(new_token.data_, sesh.data_));
    for (auto [addr, height, balances] :
         {std::tuple{a, uint64_t{3}, std::vector<cryptonote::claim_balance>{{sesh, 100u}}},
          std::tuple{
                  a,
                  uint64_t{5},
                  std::vector<cryptonote::claim_balance>{{new_token, e18 * 2u}, {sesh, 100u}}},
          std::tuple{
                  new_token_only,
                  uint64_t{5},
                  std::vector<cryptonote::claim_balance>{{new_token, e18 * 5u}}}}) {
        auto claim = eth::rewards_claim<bls381_scheme>(rewards, NET, addr, height);
        EXPECT_EQ(claim.balances, balances) << "at height " << height;
        EXPECT_EQ(claim.message, bls381_signing::rewards_message(NET, addr, balances));
    }
}
