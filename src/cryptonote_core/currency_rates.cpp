#include "currency_rates.h"

#include <algorithm>
#include <stdexcept>

#include "common/format.h"
#include "common/uint128_format.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_core/ethereum_transactions.h"
#include "l2_tracker/l2_tracker.h"

namespace cryptonote {

void check_rates(std::span<const oxen::uint128> prev, std::span<const oxen::uint128> rates) {
    if (rates.size() != prev.size())
        throw std::runtime_error{
                "Invalid l2_rates: {} rates for {} currencies"_format(rates.size(), prev.size())};
    for (size_t c = 0; c < rates.size(); c++)
        if (auto [lo, hi] = rate_step_range(prev[c]); rates[c] < lo || rates[c] > hi)
            throw std::runtime_error{
                    "Invalid l2_rates: currency {}'s rate {} is outside [{}, {}] of its previous "
                    "rate {}"_format(c, rates[c], lo, hi, prev[c])};
}

size_t pending_count(const rate_votes& votes) {
    return std::ranges::count_if(votes, [](const auto& v) { return !v.second.passed; });
}

void add_proposal(
        rate_votes& votes,
        const crypto::hash& txid,
        const eth::address& token,
        const oxen::uint128& rate,
        uint64_t height,
        uint32_t weight) {
    for (const auto& [id, vote] : votes)
        if (vote.height_added == height && vote.token == token)
            throw std::runtime_error{
                    "Invalid block: more than one pool rate vote for token {}"_format(token)};
    auto [it, inserted] = votes.emplace(
            txid, rate_vote{.token = token, .rate = rate, .height_added = height, .yes = weight});
    if (!inserted)
        throw std::runtime_error{"Pool rate vote {} is already known"_format(txid)};
}

std::vector<passed_vote> tally_rate_votes(
        rate_votes& votes, const std::vector<bool>& bits, uint32_t weight, uint64_t height) {
    std::erase_if(votes, [](const auto& v) { return v.second.passed; });
    if (bits.size() != votes.size())
        throw std::runtime_error{"Block rate votes {} != pending rate vote count {}"_format(
                bits.size(), votes.size())};
    std::vector<passed_vote> passed;
    size_t i = 0;
    for (auto it = votes.begin(); it != votes.end(); i++) {
        auto& vote = it->second;
        (bits[i] ? vote.yes : vote.no) += weight;
        if (vote.margin_reached()) {
            vote.passed = true;
            passed.push_back({vote.token, vote.rate});
            ++it;
        } else if (vote.failed(height))
            it = votes.erase(it);
        else
            ++it;
    }
    return passed;
}

bool rate_vote_valid(
        const eth::address& token,
        const oxen::uint128& rate,
        std::span<const eth::address> tokens) {
    return rate != 0 || std::ranges::find(tokens, token) != tokens.end();
}

void check_rate_vote_txs(std::span<const transaction> txs, std::span<const eth::address> tokens) {
    for (const auto& tx : txs) {
        eth::event::PoolRateVote vote;
        if (tx.type == txtype::ethereum_pool_rate_vote && eth::extract_event(tx, vote, nullptr) &&
            !rate_vote_valid(vote.token, vote.rate, tokens))
            throw std::runtime_error{
                    "Invalid pool rate vote tx {}: a rate of 0 for {}, which isn't a currency"_format(
                            get_transaction_hash(tx), vote.token)};
    }
}

std::vector<oxen::uint128> rate_context::expected_rates(
        std::span<const eth::currency_rate> reading) const {
    std::vector<oxen::uint128> rates;
    rates.reserve(tokens.size());
    for (size_t c = 0; c < tokens.size(); c++) {
        const auto [lo, hi] = rate_step_range(prev[c]);
        rates.push_back(std::clamp(*reading_of(reading, tokens[c]), lo, hi));
    }
    return rates;
}

bool in_sesh_window(network_type nettype, uint64_t height) {
    auto hf23 = hard_fork_begins(nettype, feature::CURRENCY_RATES);
    return hf23 && height >= *hf23 && height - *hf23 < SESH_OVERRIDE_BLOCKS;
}

bool rate_context::sesh_overridden(const eth::address& token) const {
    return sesh_window && tokens.size() > SESH_CURRENCY && token == tokens[SESH_CURRENCY];
}

oxen::uint128 rate_context::prev_of(const eth::address& token) const {
    auto it = std::ranges::find(tokens, token);
    return it == tokens.end() ? oxen::uint128{} : prev[it - tokens.begin()];
}

std::optional<oxen::uint128> rate_context::reading_of(
        std::span<const eth::currency_rate> reading, const eth::address& token) const {
    if (sesh_overridden(token))
        return oxen::uint128{};
    if (auto it = std::ranges::find(reading, token, &eth::currency_rate::token);
        it != reading.end())
        return it->per_block;
    if (std::ranges::find(tokens, token) != tokens.end())
        return oxen::uint128{};
    return std::nullopt;
}

std::vector<eth::currency_rate> rate_context::token_readings(
        std::span<const eth::currency_rate> reading) const {
    std::vector<eth::currency_rate> result;
    for (const auto& t : tokens)
        if (!sesh_overridden(t))
            result.push_back({t, *reading_of(reading, t)});
    for (const auto& r : reading)
        if (!sesh_overridden(r.token) &&
            std::ranges::find(result, r.token, &eth::currency_rate::token) == result.end()) {
            const auto rate = *reading_of(reading, r.token);
            if (rate_vote_valid(r.token, rate, tokens))
                result.push_back({r.token, rate});
        }
    return result;
}

std::vector<bool> rate_context::vote_bits(std::span<const eth::currency_rate> reading) const {
    std::vector<bool> bits;
    for (const auto& [id, vote] : votes)
        if (!vote.passed)
            bits.push_back(rate_vote_yes(
                    vote.rate,
                    reading_of(reading, vote.token).value_or(oxen::uint128{}),
                    prev_of(vote.token)));
    return bits;
}

std::vector<eth::currency_rate> rate_context::proposals(
        std::span<const eth::currency_rate> reading, uint32_t trigger_bp) const {
    std::vector<eth::currency_rate> result;
    for (const auto& [token, rate] : token_readings(reading)) {
        if (!differs_by_more_than(rate, prev_of(token), trigger_bp))
            continue;
        const rate_vote* pending = nullptr;
        size_t pending_count = 0;
        for (const auto& [id, vote] : votes)
            if (!vote.passed && vote.token == token) {
                pending = &vote;
                pending_count++;
            }
        if (pending_count > 1 ||
            (pending && !differs_by_more_than(rate, pending->rate, trigger_bp)))
            continue;
        result.push_back({token, rate});
    }
    return result;
}

}  // namespace cryptonote
