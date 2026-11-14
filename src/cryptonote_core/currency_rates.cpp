#include "currency_rates.h"

#include <algorithm>
#include <stdexcept>

#include "common/format.h"
#include "common/uint128_format.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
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
        auto it = std::find_if(reading.begin(), reading.end(), [&](const auto& r) {
            return r.token == tokens[c];
        });
        const auto [lo, hi] = rate_step_range(prev[c]);
        rates.push_back(std::clamp(it == reading.end() ? oxen::uint128{} : it->per_block, lo, hi));
    }
    return rates;
}

}  // namespace cryptonote
