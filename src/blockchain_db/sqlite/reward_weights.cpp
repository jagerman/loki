#include "reward_weights.h"

#include <common/format.h>
#include <cryptonote_core/service_node_list.h>

#include <bit>
#include <cassert>
#include <map>
#include <stdexcept>

namespace cryptonote {

node_recipients reward_recipients(
        hf hf_version, network_type nettype, const service_nodes::service_node_info& info) {
    node_recipients r{.eth = hf_version >= hf::hf21_eth, .fee = info.operator_address};
    // Localdev has no cryptonote->ETH address step, so the nodes from before it have no ETH
    // address; they are paid at their OXEN addresses instead (which tests expect).
    if (r.eth && nettype == network_type::LOCALDEV && !info.operator_ethereum_address)
        r.eth = false;

    if (r.eth)
        r.fee = info.contributors.size() ? info.contributors[0].ethereum_beneficiary
                                         : info.operator_ethereum_address;

    if (hf_version >= feature::OPERATOR_FEE_BASIS_POINTS
                ? std::get<service_nodes::fee_basis_points>(info.fee).bp == STAKING_FEE_BASIS
                : std::get<service_nodes::fee_portions>(info.fee).portions == old::STAKING_PORTIONS)
        r.sole = r.fee;
    else if (
            info.contributors.size() == 1 &&
            info.contributors[0].amount == info.staking_requirement) {
        if (r.eth)
            r.sole = info.contributors[0].ethereum_beneficiary;
        else if (info.contributors[0].address == info.operator_address)
            r.sole = info.operator_address;
    }
    return r;
}

unsigned stake_fraction_shift(const oxen::uint128& requirement) {
    return static_cast<unsigned>(std::bit_width(requirement.hi()));
}

bool stake_fraction_rounds_up(const oxen::uint128& requirement) {
    const auto s = stake_fraction_shift(requirement);
    return requirement >> s << s != requirement;
}

oxen::uint128 stake_fraction(const oxen::uint128& amount, const oxen::uint128& requirement) {
    assert(requirement > 0 && amount <= requirement);
    const auto s = stake_fraction_shift(requirement);
    if (s == 0)
        return (amount << 64) / requirement.lo();
    // R* >> s, from 2^63 up to 2^64 inclusive; amount·2^(64−s) fits, as amount ≤ R < 2^(64+s).
    const oxen::uint128 divisor =
            (requirement >> s) + (stake_fraction_rounds_up(requirement) ? 1u : 0u);
    const oxen::uint128 numerator = amount << (64 - s);
    // A divisor of 2^64 (the top 64 bits of R all set, and some below them) divides by a shift
    if (divisor.hi())
        return numerator >> 64;
    return numerator / divisor.lo();
}

rewards_address contributor_recipient(
        const node_recipients& recipients,
        const service_nodes::service_node_info& info,
        size_t contributor_index) {
    const auto& c = info.contributors[contributor_index];
    if (recipients.eth)
        return c.ethereum_beneficiary;
    return c.address;
}

using wallet_sums = std::map<rewards_address, oxen::uint128, rewards_address_less>;

// The node's share of each of its wallets, as numerators over 2^64 (summing to at most 2^64).
static std::vector<std::pair<rewards_address, oxen::uint128>> node_shares(
        hf hf_version,
        network_type nettype,
        const crypto::public_key& pubkey,
        const service_nodes::service_node_info& info) {
    std::vector<std::pair<rewards_address, oxen::uint128>> shares;
    auto recipients = reward_recipients(hf_version, nettype, info);
    if (recipients.sole) {
        shares.emplace_back(*recipients.sole, REWARD_WEIGHT_WHOLE);
        return shares;
    }
    // The weighted split only exists from HF23, where every fee is in basis points
    const uint64_t bp = std::get<service_nodes::fee_basis_points>(info.fee).bp;
    if (bp > STAKING_FEE_BASIS)
        throw std::logic_error{
                "Internal error: service node {} has an operator fee of {} basis points"_format(
                        pubkey, bp)};
    // The fee as a fraction of 2^64 (less than the whole: a 100% fee makes a sole recipient)
    const uint64_t fee = ((oxen::uint128{bp} << 64) / STAKING_FEE_BASIS).to_u64();
    if (fee > 0)
        shares.emplace_back(recipients.fee, fee);
    const oxen::uint128 after_fee = REWARD_WEIGHT_WHOLE - fee;
    oxen::uint128 node_total = fee;
    for (size_t i = 0; i < info.contributors.size(); i++) {
        const auto& amount = info.contributors[i].amount;
        if (amount > info.staking_requirement)
            throw std::runtime_error{
                    "Service node {} has contributions exceeding its staking requirement"_format(
                            pubkey)};
        const auto frac = stake_fraction(amount, info.staking_requirement);
        // mulhi(2^64 - fee, frac), either of which can be the whole 2^64
        const oxen::uint128 share =
                frac == REWARD_WEIGHT_WHOLE ? after_fee : after_fee.mul_frac(frac.lo());
        if (share > 0) {
            shares.emplace_back(contributor_recipient(recipients, info, i), share);
            node_total += share;
        }
    }
    if (node_total > REWARD_WEIGHT_WHOLE)
        throw std::runtime_error{
                "Service node {} has contributions exceeding its staking requirement"_format(
                        pubkey)};
    return shares;
}

static void add_node(
        wallet_sums& sums,
        hf hf_version,
        network_type nettype,
        const crypto::public_key& pubkey,
        const service_nodes::service_node_info& info) {
    for (const auto& [addr, share] : node_shares(hf_version, nettype, pubkey, info))
        sums[addr] += share;
}

static void remove_node(
        wallet_sums& sums,
        hf hf_version,
        network_type nettype,
        const crypto::public_key& pubkey,
        const service_nodes::service_node_info& info) {
    for (const auto& [addr, share] : node_shares(hf_version, nettype, pubkey, info)) {
        auto it = sums.find(addr);
        if (it == sums.end() || it->second < share)
            throw std::logic_error{
                    "Internal error: removing service node {}'s reward shares from wallet sums "
                    "that don't hold them"_format(pubkey)};
        it->second -= share;
        if (it->second == 0)
            sums.erase(it);
    }
}

// Each wallet's sum divided by the number of nodes
static reward_weights weights_from_sums(const wallet_sums& sums, uint64_t N) {
    reward_weights result;
    if (N == 0)
        return result;
    oxen::uint128 total;
    result.reserve(sums.size());
    for (const auto& [addr, sum] : sums)
        if (auto weight = sum / N; weight > 0) {
            total += weight;
            result.emplace_back(addr, weight);
        }
    if (total > REWARD_WEIGHT_WHOLE)
        throw std::logic_error{"Internal error: the reward weights sum to more than the whole"};
    return result;
}

reward_weights compute_reward_weights(
        hf hf_version, network_type nettype, std::span<const payable_node> payable) {
    wallet_sums sums;
    for (const auto& [pubkey, info] : payable)
        add_node(sums, hf_version, nettype, pubkey, *info);
    return weights_from_sums(sums, payable.size());
}

std::shared_ptr<const reward_weights> reward_weights_cache::get(
        hf version,
        network_type nettype,
        const std::vector<payable_node>& nodes,
        update_stats* stats) {
    update_stats st;
    try {
        if (!weights || version != hf_version) {
            st.full = true;
            sums.clear();
            for (const auto& [pubkey, info] : nodes)
                add_node(sums, version, nettype, pubkey, *info);
            st.added = nodes.size();
        } else {
            // Both lists are sorted by pubkey: walk them together, taking out the shares of the
            // nodes that left or whose info changed, and putting in those of the nodes that
            // joined or whose info changed.
            auto old_it = payable.cbegin(), new_it = nodes.cbegin();
            while (old_it != payable.end() || new_it != nodes.end()) {
                if (new_it == nodes.end() ||
                    (old_it != payable.end() && old_it->first < new_it->first)) {
                    remove_node(sums, version, nettype, old_it->first, *old_it->second);
                    st.removed++;
                    ++old_it;
                } else if (old_it == payable.end() || new_it->first < old_it->first) {
                    add_node(sums, version, nettype, new_it->first, *new_it->second);
                    st.added++;
                    ++new_it;
                } else {
                    if (old_it->second != new_it->second) {
                        remove_node(sums, version, nettype, old_it->first, *old_it->second);
                        add_node(sums, version, nettype, new_it->first, *new_it->second);
                        st.removed++;
                        st.added++;
                    }
                    ++old_it;
                    ++new_it;
                }
            }
        }
        if (st.full || st.removed || st.added || nodes.size() != payable.size())
            weights = std::make_shared<const reward_weights>(weights_from_sums(sums, nodes.size()));
        hf_version = version;
        payable = nodes;
    } catch (...) {
        // The sums may be partly updated: start again from nothing next time.
        weights.reset();
        payable.clear();
        sums.clear();
        throw;
    }
    assert(*weights == compute_reward_weights(version, nettype, nodes));
    if (stats)
        *stats = st;
    return weights;
}

}  // namespace cryptonote
