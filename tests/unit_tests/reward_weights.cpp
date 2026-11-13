#include "blockchain_db/sqlite/reward_weights.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <map>
#include <random>

#include "common/uint128_format.h"
#include "cryptonote_core/service_node_list.h"

namespace {

using cryptonote::REWARD_WEIGHT_WHOLE;
using cryptonote::reward_weights;
using cryptonote::rewards_address;
using oxen::uint128;
using service_nodes::service_node_info;

// The weighted split is from HF23; PRE_HF23 is only for the cache's change of hard fork, and for
// what a fee in portions does.
constexpr auto HF23 = cryptonote::hf::hf23_larger_pulse;
constexpr auto PRE_HF23 = cryptonote::hf::hf22_eth_fixup;
constexpr auto NET = cryptonote::network_type::FAKECHAIN;
constexpr uint64_t REQ = 25'000'000'000'000;

eth::address wallet(uint8_t i) {
    eth::address a{};
    a.data_[0] = 1;
    a.data_[19] = i;
    return a;
}

struct contribution {
    uint8_t wallet;
    uint64_t amount;
};

// A node with its fee in basis points
std::shared_ptr<const service_node_info> node(
        uint64_t fee_bp, std::vector<contribution> contributions, uint64_t requirement = REQ) {
    auto info = std::make_shared<service_node_info>();
    info->staking_requirement = requirement;
    info->fee = service_nodes::fee_basis_points{fee_bp};
    for (const auto& c : contributions) {
        auto& contributor = info->contributors.emplace_back();
        contributor.amount = c.amount;
        contributor.ethereum_address = contributor.ethereum_beneficiary = wallet(c.wallet);
    }
    if (!contributions.empty())
        info->operator_ethereum_address = wallet(contributions[0].wallet);
    return info;
}

std::vector<cryptonote::payable_node> nodes(
        std::vector<std::shared_ptr<const service_node_info>> infos) {
    std::vector<cryptonote::payable_node> result;
    for (size_t i = 0; i < infos.size(); i++) {
        crypto::public_key pk{};
        pk.data_[0] = static_cast<unsigned char>(i);
        pk.data_[1] = static_cast<unsigned char>(i >> 8);
        result.emplace_back(pk, std::move(infos[i]));
    }
    return result;
}

std::map<std::string, uint128> as_map(const reward_weights& w) {
    std::map<std::string, uint128> m;
    for (const auto& [addr, weight] : w)
        m["{}"_format(std::get<eth::address>(addr))] = weight;
    return m;
}

std::string name(uint8_t i) {
    return "{}"_format(wallet(i));
}

uint128 total(const reward_weights& w) {
    uint128 t;
    for (const auto& [addr, weight] : w)
        t += weight;
    return t;
}

// The same node as before HF23, with its fee in portions
std::shared_ptr<const service_node_info> node_portions(
        uint64_t portions, std::vector<contribution> contributions, uint64_t requirement = REQ) {
    auto info =
            std::make_shared<service_node_info>(*node(0, std::move(contributions), requirement));
    info->fee = service_nodes::fee_portions{portions};
    return info;
}

TEST(reward_weights, no_payable_nodes) {
    EXPECT_TRUE(cryptonote::compute_reward_weights(HF23, NET, {}).empty());
}

TEST(reward_weights, one_wallet_gets_everything) {
    // A single node with one contributor staking it all (which also gets the fee)
    auto w = cryptonote::compute_reward_weights(HF23, NET, nodes({node(0, {{7, REQ}})}));
    EXPECT_EQ(as_map(w), (std::map<std::string, uint128>{{name(7), REWARD_WEIGHT_WHOLE}}));

    // N a power of two, with the same sole recipient on every node, some by a 100% fee
    for (size_t n : {2, 4, 8, 64}) {
        std::vector<std::shared_ptr<const service_node_info>> infos;
        for (size_t i = 0; i < n; i++)
            infos.push_back(
                    i % 2 ? node(0, {{7, REQ}}) : node(10'000, {{7, REQ / 2}, {9, REQ / 2}}));
        w = cryptonote::compute_reward_weights(HF23, NET, nodes(infos));
        EXPECT_EQ(as_map(w), (std::map<std::string, uint128>{{name(7), REWARD_WEIGHT_WHOLE}}))
                << n << " nodes";
    }
}

TEST(reward_weights, exact_shares) {
    // No fee, two equal contributors on each of two nodes
    auto w = cryptonote::compute_reward_weights(
            HF23,
            NET,
            nodes({node(0, {{1, REQ / 2}, {2, REQ / 2}}), node(0, {{3, REQ / 2}, {4, REQ / 2}})}));
    const uint128 quarter = REWARD_WEIGHT_WHOLE >> 2;
    EXPECT_EQ(
            as_map(w),
            (std::map<std::string, uint128>{
                    {name(1), quarter},
                    {name(2), quarter},
                    {name(3), quarter},
                    {name(4), quarter}}));

    // A 25% fee (2,500 basis points: 2^62 of 2^64) to the first contributor, who staked 3/4: it
    // gets 2^62 + mulhi(3*2^62, 3*2^62) = 13 * 2^60, the other mulhi(3*2^62, 2^62) = 3 * 2^60.
    w = cryptonote::compute_reward_weights(
            HF23, NET, nodes({node(2'500, {{1, REQ / 4 * 3}, {2, REQ / 4}})}));
    EXPECT_EQ(
            as_map(w),
            (std::map<std::string, uint128>{
                    {name(1), uint128{13u} << 60}, {name(2), uint128{3u} << 60}}));
    EXPECT_EQ(total(w), REWARD_WEIGHT_WHOLE);

    // Shares summed across nodes before the one division by N (3): wallet 1's 2^64 + 2^63 divides
    // to (2^64 + 2^63) / 3 exactly, rather than to 2^64/3 + 2^63/3 rounded separately.
    w = cryptonote::compute_reward_weights(
            HF23,
            NET,
            nodes({node(0, {{1, REQ}}),
                   node(0, {{1, REQ / 2}, {2, REQ / 2}}),
                   node(0, {{3, REQ}})}));
    EXPECT_EQ(
            as_map(w),
            (std::map<std::string, uint128>{
                    {name(1), (REWARD_WEIGHT_WHOLE + (REWARD_WEIGHT_WHOLE >> 1)) / 3},
                    {name(2), (REWARD_WEIGHT_WHOLE >> 1) / 3},
                    {name(3), REWARD_WEIGHT_WHOLE / 3}}));
}

// The fee is (bp << 64) / 10000 of the node's share.  A 23.45% fee, a contributor (not the
// operator) with 10,500 of a 25,000 stake, in one of 2,000 nodes.
TEST(reward_weights, basis_points_fee_known_answer) {
    std::vector<std::shared_ptr<const service_node_info>> infos;
    infos.push_back(node(2345, {{1, 14'500}, {2, 10'500}}, 25'000));
    for (int i = 1; i < 2000; i++)
        infos.push_back(node(0, {{3, REQ}}));
    auto w = as_map(cryptonote::compute_reward_weights(HF23, NET, nodes(infos)));
    const uint128 weight = w.at(name(2));
    EXPECT_EQ(weight, uint128{2'965'406'343'569'178u});
    EXPECT_EQ(
            (uint128{25u} * 1'000'000'000'000'000'000u).mul_frac(weight.lo()),
            uint128{4'018'874'999'999'998u});

    // A 100% fee (10,000 basis points) makes the operator the sole recipient
    w = as_map(cryptonote::compute_reward_weights(
            HF23, NET, nodes({node(10'000, {{1, REQ / 2}, {2, REQ / 2}})})));
    EXPECT_EQ(w, (std::map<std::string, uint128>{{name(1), REWARD_WEIGHT_WHOLE}}));
}

// A fee above 100% can't get into a node (registration clamps it), but would be an internal error.
TEST(reward_weights, basis_points_fee_above_the_whole) {
    EXPECT_THROW(
            cryptonote::compute_reward_weights(
                    HF23, NET, nodes({node(10'001, {{1, REQ / 2}, {2, REQ / 2}})})),
            std::logic_error);
}

// The weights only take a fee in basis points (as every node has from HF23): a fee in portions
// throws, whatever the hard fork.
TEST(reward_weights, fee_in_portions_throws) {
    for (auto hf : {HF23, PRE_HF23})
        EXPECT_THROW(
                cryptonote::compute_reward_weights(
                        hf, NET, nodes({node_portions(0, {{1, REQ / 2}, {2, REQ / 2}})})),
                std::bad_variant_access)
                << static_cast<int>(hf);
}

// The recipients (which the reward payments before HF23 share with the weights) before HF21
TEST(reward_weights, oxen_recipients_before_hf21) {
    service_node_info info;
    info.staking_requirement = REQ;
    info.fee = service_nodes::fee_portions{0};
    info.operator_address.m_spend_public_key.data_[0] = 1;
    auto& c = info.contributors.emplace_back();
    c.amount = REQ;
    c.address.m_spend_public_key.data_[0] = 2;
    // A single full contributor that isn't the operator isn't a sole recipient before HF21: the
    // operator gets the (zero) fee, and the contributor everything else.
    auto r = cryptonote::reward_recipients(cryptonote::hf::hf20_eth_transition, NET, info);
    EXPECT_FALSE(r.eth);
    EXPECT_FALSE(r.sole);
    EXPECT_EQ(std::get<cryptonote::account_public_address>(r.fee), info.operator_address);
    EXPECT_EQ(
            std::get<cryptonote::account_public_address>(
                    cryptonote::contributor_recipient(r, info, 0)),
            c.address);
}

TEST(reward_weights, contributions_above_requirement) {
    EXPECT_THROW(
            cryptonote::compute_reward_weights(HF23, NET, nodes({node(0, {{1, REQ + 1}})})),
            std::runtime_error);
    EXPECT_THROW(
            cryptonote::compute_reward_weights(
                    HF23, NET, nodes({node(0, {{1, REQ / 2 + 1}, {2, REQ / 2}})})),
            std::runtime_error);
}

#ifdef __SIZEOF_INT128__
// Computes the weights the straightforward way, in native 128-bit arithmetic: every node's share of
// each wallet, summed, then divided by N.
std::map<std::string, uint128> reference_weights(
        const std::vector<std::shared_ptr<const service_node_info>>& infos) {
    using u128 = unsigned __int128;
    const u128 whole = u128{1} << 64;
    std::map<std::string, u128> sums;
    for (const auto& info : infos) {
        const auto& cs = info->contributors;
        auto beneficiary = [&](size_t i) { return "{}"_format(cs[i].ethereum_beneficiary); };
        const uint64_t bp = std::get<service_nodes::fee_basis_points>(info->fee).bp;
        if (bp == 10'000 || (cs.size() == 1 && cs[0].amount == info->staking_requirement)) {
            sums[beneficiary(0)] += whole;
            continue;
        }
        const u128 fee = (u128{bp} << 64) / 10'000;
        if (fee)
            sums[beneficiary(0)] += fee;
        for (size_t i = 0; i < cs.size(); i++) {
            const u128 frac = (u128{cs[i].amount} << 64) / info->staking_requirement;
            const u128 share = frac == whole ? whole - fee : ((whole - fee) * frac) >> 64;
            if (share)
                sums[beneficiary(i)] += share;
        }
    }
    std::map<std::string, uint128> result;
    for (const auto& [w, sum] : sums)
        if (u128 weight = sum / infos.size())
            result[w] = uint128{static_cast<uint64_t>(weight >> 64), static_cast<uint64_t>(weight)};
    return result;
}

TEST(reward_weights, random_against_reference) {
    std::mt19937_64 rng{12345};
    for (int round = 0; round < 300; round++) {
        const size_t n = 1 + rng() % (round < 200 ? 12 : 1500);
        std::vector<std::shared_ptr<const service_node_info>> infos;
        size_t contributors = 0;
        for (size_t i = 0; i < n; i++) {
            const uint64_t req = REQ / 2 + rng() % REQ;
            std::vector<contribution> cs;
            uint64_t left = req;
            const size_t k = 1 + rng() % 10;
            for (size_t j = 0; j < k && left; j++) {
                const uint64_t amount = j + 1 == k ? left : 1 + rng() % left;
                cs.push_back({static_cast<uint8_t>(rng() % 40), amount});
                left -= amount;
            }
            contributors += cs.size();
            uint64_t fee;
            switch (rng() % 4) {
                case 0: fee = 0; break;
                case 1: fee = 10'000; break;
                default: fee = rng() % 10'000;
            }
            infos.push_back(node(fee, std::move(cs), req));
        }
        auto w = cryptonote::compute_reward_weights(HF23, NET, nodes(infos));
        ASSERT_EQ(as_map(w), reference_weights(infos)) << "round " << round;
        // Every node's stake is fully allocated, so the only shortfall is from the roundings down:
        // under 2 per contributor in a node's share, and under 1 per wallet in the division.
        const auto t = total(w);
        ASSERT_LE(t, REWARD_WEIGHT_WHOLE);
        ASSERT_GE(t + 2 * contributors + w.size(), REWARD_WEIGHT_WHOLE) << "round " << round;
    }
}
#endif

TEST(reward_weights, cache_updates) {
    cryptonote::reward_weights_cache cache;
    cryptonote::reward_weights_cache::update_stats st;
    auto a = node(0, {{1, REQ}}), b = node(0, {{2, REQ / 2}, {3, REQ / 2}});
    auto list = nodes({a, b});

    auto w1 = cache.get(HF23, NET, list, &st);
    EXPECT_TRUE(st.full);
    // The same nodes and infos: nothing to do, and the same weights
    auto w2 = cache.get(HF23, NET, nodes({a, b}), &st);
    EXPECT_FALSE(st.full);
    EXPECT_EQ(st.removed, 0);
    EXPECT_EQ(st.added, 0);
    EXPECT_EQ(w1, w2);

    // The same values in a new info (as an unrelated change to a node makes): taken out and put
    // back, giving the same weights
    auto b_copy = std::make_shared<const service_node_info>(*b);
    auto w3 = cache.get(HF23, NET, nodes({a, b_copy}), &st);
    EXPECT_FALSE(st.full);
    EXPECT_EQ(st.removed, 1);
    EXPECT_EQ(st.added, 1);
    EXPECT_EQ(*w3, *w1);
    // A node joining, then leaving
    cache.get(HF23, NET, nodes({a, b_copy, b}), &st);
    EXPECT_EQ(st.removed, 0);
    EXPECT_EQ(st.added, 1);
    cache.get(HF23, NET, nodes({a}), &st);
    EXPECT_EQ(st.removed, 2);
    EXPECT_EQ(st.added, 0);
    // The cache keeps the infos it compared against alive, so none can be freed and its address
    // reused for a different info while it is cached.
    std::weak_ptr<const service_node_info> weak = a;
    a.reset();
    list.clear();
    EXPECT_FALSE(weak.expired());

    // Another hard fork (which can change who is paid) starts again.  (The other fork is before
    // HF23, so the node has its fee in portions there, which as a sole recipient's isn't read.)
    cache.get(PRE_HF23, NET, nodes({node_portions(0, {{1, REQ}})}), &st);
    EXPECT_TRUE(st.full);

    // A failed update (a contribution above the requirement) starts again from nothing
    EXPECT_THROW(cache.get(HF23, NET, nodes({node(0, {{1, REQ + 1}})})), std::runtime_error);
    cache.get(HF23, NET, nodes({b}), &st);
    EXPECT_TRUE(st.full);
}

// Over a long run of blocks with churn (nodes joining and leaving, infos copied unchanged or
// changed in fee, stakes or recipients, nodes dropping out of and back into the payable list), the
// cache's weights are exactly a full computation's after every block.
TEST(reward_weights, cache_matches_full_build_through_churn) {
    std::mt19937_64 rng{777};
    auto random_node = [&rng] {
        const uint64_t req = REQ / 2 + rng() % REQ;
        std::vector<contribution> cs;
        uint64_t left = req;
        const size_t k = 1 + rng() % 6;
        for (size_t j = 0; j < k && left; j++) {
            const uint64_t amount = j + 1 == k ? left : 1 + rng() % left;
            cs.push_back({static_cast<uint8_t>(rng() % 30), amount});
            left -= amount;
        }
        uint64_t fee = rng() % 4 == 0 ? 10'000 : rng() % 10'000 / (1 + rng() % 4);
        return node(fee, std::move(cs), req);
    };

    struct entry {
        crypto::public_key pk;
        std::shared_ptr<const service_node_info> info;
        bool payable = true;
    };
    std::vector<entry> all;
    auto new_pk = [&rng] {
        crypto::public_key pk;
        for (auto& b : pk.data_)
            b = static_cast<unsigned char>(rng());
        return pk;
    };
    for (int i = 0; i < 200; i++)
        all.push_back({new_pk(), random_node()});

    cryptonote::reward_weights_cache cache;
    cryptonote::reward_weights_cache::update_stats st;
    size_t full = 0, partial = 0, removed = 0, added = 0;
    for (int block = 0; block < 3000; block++) {
        const int changes = rng() % 6;
        for (int c = 0; c < changes; c++) {
            auto& e = all[rng() % all.size()];
            switch (rng() % 7) {
                case 0: all.push_back({new_pk(), random_node()}); break;
                case 1:
                    if (all.size() > 1)
                        all.erase(all.begin() + rng() % all.size());
                    break;
                case 2: e.info = std::make_shared<const service_node_info>(*e.info); break;
                case 3: {
                    auto copy = std::make_shared<service_node_info>(*e.info);
                    copy->fee = service_nodes::fee_basis_points{rng() % 10'001};
                    e.info = std::move(copy);
                    break;
                }
                case 4: e.info = random_node(); break;
                case 5: {
                    auto copy = std::make_shared<service_node_info>(*e.info);
                    copy->contributors[rng() % copy->contributors.size()].ethereum_beneficiary =
                            wallet(static_cast<uint8_t>(rng() % 30));
                    e.info = std::move(copy);
                    break;
                }
                case 6: e.payable = !e.payable; break;
            }
        }
        std::vector<cryptonote::payable_node> list;
        for (const auto& e : all)
            if (e.payable)
                list.emplace_back(e.pk, e.info);
        std::sort(list.begin(), list.end(), [](const auto& a, const auto& b) {
            return a.first < b.first;
        });
        auto w = cache.get(HF23, NET, list, &st);
        ASSERT_EQ(*w, cryptonote::compute_reward_weights(HF23, NET, list)) << "block " << block;
        ASSERT_LE(total(*w), REWARD_WEIGHT_WHOLE);
        (st.full ? full : partial)++;
        removed += st.removed;
        added += st.added;
    }
    EXPECT_EQ(full, 1);  // The first block
    EXPECT_GT(removed, 1000);
    EXPECT_GT(added, 1000);

    // One wallet getting everything, kept across blocks as the nodes change
    std::vector<std::shared_ptr<const service_node_info>> sole;
    for (int n = 1; n <= 64; n *= 2) {
        while (sole.size() < static_cast<size_t>(n))
            sole.push_back(
                    sole.size() % 2 ? node(0, {{7, REQ}})
                                    : node(10'000, {{7, REQ / 2}, {9, REQ / 2}}));
        sole[0] = std::make_shared<const service_node_info>(*sole[0]);
        auto w = cache.get(HF23, NET, nodes(sole), &st);
        EXPECT_FALSE(st.full);
        EXPECT_EQ(as_map(*w), (std::map<std::string, uint128>{{name(7), REWARD_WEIGHT_WHOLE}}))
                << n << " nodes";
    }
}

}  // namespace
