#include "accrued_history.h"

#include <common/format.h>
#include <common/guts.h>

#include <algorithm>
#include <cassert>

#include "logging/oxen_logger.h"

namespace cryptonote {

static auto logcat = oxen::log::Cat("blockchain.db.rewards");

static std::span<const unsigned char> address_bytes(const rewards_address& a) {
    return std::visit(
            [](const auto& addr) -> std::span<const unsigned char> {
                return tools::span_guts(addr);
            },
            a);
}

bool rewards_address_less::operator()(const rewards_address& a, const rewards_address& b) const {
    auto x = address_bytes(a), y = address_bytes(b);
    return std::lexicographical_compare(x.begin(), x.end(), y.begin(), y.end());
}

bool lifetime_key_less::operator()(const lifetime_key& a, const lifetime_key& b) const {
    if (rewards_address_less{}(a.address, b.address))
        return true;
    if (rewards_address_less{}(b.address, a.address))
        return false;
    return a.currency < b.currency;
}

template <typename Key, typename Row, typename KeyLess>
void accrued_history<Key, Row, KeyLess>::reset(uint64_t height, const rows& start) {
    wallets.clear();
    for (const auto& [key, row] : start) {
        auto& w = wallets[key];
        w.first_height = height;
        w.ring[slot(height)] = {.height = height, .present = true, .row = row};
    }
    min_height = current = height;
    nothing_held = false;
}

template <typename Key, typename Row, typename KeyLess>
void accrued_history<Key, Row, KeyLess>::advance(uint64_t height, const changes& block_changes) {
    if (nothing_held || height != current + 1)
        throw std::logic_error{"Internal error: rewards history at {} cannot advance to {}"_format(
                current, height)};

    const auto prev = slot(current), next = slot(height);
    for (auto& [key, w] : wallets) {
        w.ring[next] = w.ring[prev];
        w.ring[next].height = height;
    }
    current = height;
    if (current + 1 >= REWARDS_HISTORY)
        min_height = std::max(min_height, current + 1 - REWARDS_HISTORY);

    for (const auto& [key, row] : block_changes) {
        auto it = wallets.find(key);
        if (row) {
            if (it == wallets.end())
                it = wallets.emplace(key, wallet{.first_height = height}).first;
            auto& w = it->second;
            w.ring[next] = {.height = height, .present = true, .row = *row};
            w.removed_height.reset();
        } else if (it != wallets.end()) {
            auto& w = it->second;
            w.ring[next].present = false;
            if (!w.removed_height)
                w.removed_height = height;
        }
    }

    std::erase_if(wallets, [this](const auto& item) {
        return item.second.removed_height && *item.second.removed_height <= min_height;
    });
}

template <typename Key, typename Row, typename KeyLess>
void accrued_history<Key, Row, KeyLess>::rewind(uint64_t height) {
    if (!contains(height)) {
        if (height < min_height || nothing_held) {
            wallets.clear();
            min_height = current = height;
            nothing_held = true;
        }
        // (Rewinding to a height above the newest leaves it as it is.)
        return;
    }
    current = height;
    std::erase_if(
            wallets, [height](const auto& item) { return item.second.first_height > height; });
    for (auto& [key, w] : wallets) {
        for (auto& s : w.ring)
            if (s.height != INVALID_HEIGHT && s.height > height)
                s.height = INVALID_HEIGHT;
        if (w.removed_height && *w.removed_height > height)
            w.removed_height.reset();
        // Rewound to while removed, but after a re-adding cleared the height it was removed at:
        // `height` is a conservative stand-in, which only delays dropping it.
        if (!w.removed_height && !w.ring[slot(height)].present)
            w.removed_height = height;
    }
}

template <typename Key, typename Row, typename KeyLess>
auto accrued_history<Key, Row, KeyLess>::row_at(const wallet& w, uint64_t height) const
        -> lookup_result {
    if (height < w.first_height)
        return {.known = true};
    const auto& s = w.ring[slot(height)];
    if (s.height != height) {
        oxen::log::error(
                logcat,
                "Internal error: rewards history slot for height {} holds height {} (held: {}-{})",
                height,
                s.height,
                min_height,
                current);
        assert(s.height == height);
        return {.known = false};
    }
    if (!s.present)
        return {.known = true};
    return {.known = true, .row = s.row};
}

template <typename Key, typename Row, typename KeyLess>
auto accrued_history<Key, Row, KeyLess>::lookup(const Key& key, uint64_t height) const
        -> lookup_result {
    if (!contains(height))
        return {.known = false};
    auto it = wallets.find(key);
    if (it == wallets.end())
        return {.known = true};
    return row_at(it->second, height);
}

template <typename Key, typename Row, typename KeyLess>
void accrued_history<Key, Row, KeyLess>::for_each(
        uint64_t height, const std::function<void(const Key&, const Row&)>& f) const {
    if (!contains(height))
        throw std::logic_error{
                "Internal error: rewards history doesn't hold height {}"_format(height)};
    for (const auto& [key, w] : wallets) {
        auto r = row_at(w, height);
        if (!r.known)
            throw std::logic_error{
                    "Internal error: invalid rewards history slot for height {}"_format(height)};
        if (r.row)
            f(key, *r.row);
    }
}

template <typename Key, typename Row, typename KeyLess>
auto accrued_history<Key, Row, KeyLess>::snapshot_rows(uint64_t height) const -> rows {
    rows result;
    result.reserve(wallets.size());
    for_each(
            height, [&result](const auto& key, const auto& row) { result.emplace_back(key, row); });
    std::sort(result.begin(), result.end(), [](const auto& a, const auto& b) {
        return KeyLess{}(a.first, b.first);
    });
    return result;
}

template class accrued_history<lifetime_key, lifetime_row, lifetime_key_less>;
template class accrued_history<rewards_address, oxen_row, rewards_address_less>;
template class accrued_history<currency_index, oxen::uint128, std::less<currency_index>>;

}  // namespace cryptonote
