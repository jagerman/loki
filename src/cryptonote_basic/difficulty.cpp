// Copyright (c) 2014-2019, The Monero Project
// Copyright (c)      2018, The Loki Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#include "difficulty.h"

#include <algorithm>
#include <bit>
#include <limits>

#include "common/uint128.h"
#include "crypto/hash.h"
#include "crypto/int-util.h"
#include "cryptonote_config.h"
#include "double_rounding.h"
#include "hardfork.h"

namespace cryptonote {

using std::size_t;
using std::uint64_t;
using std::vector;

static inline bool cadd(uint64_t a, uint64_t b) {
    return a + b < a;
}

static inline bool cadc(uint64_t a, uint64_t b, bool c) {
    return a + b < a || (c && a + b == (uint64_t)-1);
}

bool check_hash(const crypto::hash& hash, difficulty_type difficulty) {
    uint64_t low, high, top, cur;
    // First check the highest word, this will most likely fail for a random hash.
    top = mul128(SWAP64LE(((const uint64_t*)&hash)[3]), difficulty, &high);
    if (high != 0) {
        return false;
    }
    low = mul128(SWAP64LE(((const uint64_t*)&hash)[0]), difficulty, &cur);
    low = mul128(SWAP64LE(((const uint64_t*)&hash)[1]), difficulty, &high);
    bool carry = cadd(cur, low);
    cur = high;
    low = mul128(SWAP64LE(((const uint64_t*)&hash)[2]), difficulty, &high);
    carry = cadc(cur, low, carry);
    carry = cadc(high, top, carry);
    return !carry;
}

void add_timestamp_and_difficulty(
        cryptonote::network_type nettype,
        uint64_t chain_height,
        std::vector<uint64_t>& timestamps,
        std::vector<difficulty_type>& difficulties,
        uint64_t timestamp,
        uint64_t cumulative_difficulty) {
    timestamps.push_back(timestamp);
    difficulties.push_back(cumulative_difficulty);

    bool before_hf16 = !is_hard_fork_at_least(nettype, hf::hf16_pulse, chain_height);

    // Trim down arrays
    while (timestamps.size() > old::DIFFICULTY_BLOCKS_COUNT(before_hf16))
        timestamps.erase(timestamps.begin());

    while (difficulties.size() > old::DIFFICULTY_BLOCKS_COUNT(before_hf16))
        difficulties.erase(difficulties.begin());
}

//---------------------------------------------------------------

// LWMA difficulty algorithm
// Background:  https://github.com/zawy12/difficulty-algorithms/issues/3
// Copyright (c) 2017-2018 Zawy (pseudocode)
// MIT license http://www.opensource.org/licenses/mit-license.php
// Copyright (c) 2018 Wownero Inc., a Monero Enterprise Alliance partner company
// Copyright (c) 2018 The Karbowanec developers (initial code)
// Copyright (c) 2018 Haven Protocol (refinements)
// Degnr8, Karbowanec, Masari, Bitcoin Gold, Bitcoin Candy, and Haven have contributed.

// This algorithm is: next_difficulty = harmonic_mean(Difficulties) * T / LWMA(Solvetimes)
// The harmonic_mean(Difficulties) = 1/average(Targets) so it is also:
// next_target = avg(Targets) * LWMA(Solvetimes) / T.
// This is "the best algorithm" because it has lowest root-mean-square error between
// needed & actual difficulty during hash attacks while having the lowest standard
// deviation during stable hashrate. That is, it's the fastest for a given stability and vice versa.
// Do not use "if solvetime < 1 then solvetime = 1" which allows a catastrophic exploit.
// Do not sort timestamps.  "Solvetimes" and "LWMA" variables must allow negatives.
// Do not use MTP as most recent block.  Do not use (POW)Limits, filtering, or tempering.
// Do not forget to set N (aka DIFFICULTY_WINDOW in Cryptonote) to recommendation below.
// The nodes' future time limit (FTL) aka CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT needs to
// be reduced from 60*60*2 to 500 seconds to prevent timestamp manipulation from miner's with
//  > 50% hash power.  If this is too small, it can be increased to 1000 at a cost in protection.

difficulty_calc_mode difficulty_mode(cryptonote::network_type nettype, uint64_t height) {
    auto result = difficulty_calc_mode::normal;

    if (nettype == network_type::DEVNET || nettype == network_type::LOCALDEV ||
        nettype == network_type::STAGENET)
        result = difficulty_calc_mode::devnet;
    else if (!is_hard_fork_at_least(nettype, hf::hf10_bulletproofs, height))
        result = difficulty_calc_mode::use_old_lwma;
    // HF12 switches to RandomX with a likely drastically reduced hashrate versus Turtle, so
    // override difficulty for the first difficulty window blocks:
    else if (auto randomx_start_height =
                     get_hard_fork_heights(nettype, hf::hf12_checkpointing).first;
             randomx_start_height && height >= *randomx_start_height &&
             height <= *randomx_start_height + old::DIFFICULTY_WINDOW)
        result = difficulty_calc_mode::hf12_override;
    else if (auto pulse_start_height = get_hard_fork_heights(nettype, hf::hf16_pulse).first;
             nettype == network_type::MAINNET && pulse_start_height &&
             height >= *pulse_start_height &&
             height <= *pulse_start_height + old::DIFFICULTY_WINDOW)
        result = difficulty_calc_mode::hf16_override;

    return result;
}

difficulty_type next_difficulty_v2(
        std::vector<std::uint64_t> timestamps,
        std::vector<difficulty_type> cumulative_difficulties,
        size_t target_seconds,
        difficulty_calc_mode mode,
        network_type nettype,
        uint64_t height) {
    // Return a difficulty of 1 for first 4 blocks if it's the start of the chain.
    if (timestamps.size() < 4)
        return 1;
    const uint64_t N = std::min<uint64_t>(old::DIFFICULTY_WINDOW, timestamps.size() - 1);
    const auto T = static_cast<int64_t>(target_seconds);
    const auto k = static_cast<int64_t>(N * (N + 1) / 2);

    int64_t weighted_solve_times = 0;
    oxen::uint128 inverse_sum;  // Σ 1/D_i in units of 2^-120, each term rounded down
    for (uint64_t i = 1; i <= N; i++) {
        int64_t solve_time =
                static_cast<int64_t>(timestamps[i]) - static_cast<int64_t>(timestamps[i - 1]);
        if (mode == difficulty_calc_mode::use_old_lwma)
            solve_time = std::max(solve_time, -7 * T);
        solve_time = std::min(solve_time, 7 * T);
        weighted_solve_times += solve_time * static_cast<int64_t>(i);
        const uint64_t difficulty = cumulative_difficulties[i] - cumulative_difficulties[i - 1];
        if (difficulty == 0)
            return 1;
        inverse_sum += (oxen::uint128{1u} << 120) / difficulty;
    }
    // A weighted average solve time (weighted_solve_times / k) that rounds to less than T/20 counts
    // as T/20, or as 1 second for a T under 20 seconds.
    const int64_t min_solve_time = std::max<int64_t>(T / 20, 1);
    if (2 * weighted_solve_times < (2 * min_solve_time - 1) * k)
        weighted_solve_times = min_solve_time * k;

    // ⌊N·T·k·0.998 · 2^120 / inverse_sum / weighted_solve_times⌋ in 128 bits: the numerator is
    // shifted up and inverse_sum down by as much as keeps the first within 128 bits and the second
    // within 64.  inverse_sum keeps all 64 of those bits unless the difficulties average above
    // about 2^36 (every mainnet window keeps them all), losing one per doubling beyond that.
    auto bit_width = [](const oxen::uint128& x) -> uint64_t {
        return x.hi() ? 64 + std::bit_width(x.hi()) : std::bit_width(x.lo());
    };
    const oxen::uint128 numerator{N * target_seconds * static_cast<uint64_t>(k) * 998};
    const uint64_t shift = std::min(127 - bit_width(numerator), 64 + 120 - bit_width(inverse_sum));
    const uint64_t divisor = (inverse_sum >> (120 - shift)).to_u64();
    const oxen::uint128 quotient =
            (numerator << shift) / divisor / (1000 * static_cast<uint64_t>(weighted_solve_times));
    uint64_t next_difficulty = quotient.hi() ? std::numeric_limits<uint64_t>::max() : quotient.lo();

    if (nettype == network_type::MAINNET)
        next_difficulty = double_rounding::rounded_as_doubles(
                next_difficulty, height, double_rounding::LWMA_DIFFICULTY_ROUNDED_UP);

    if (next_difficulty == 0)
        next_difficulty = 1;

    if (mode == difficulty_calc_mode::devnet)
        return std::min(next_difficulty, DEVNET_DIFF_CAP);

    // Rough estimate based on comparable coins, pre-merge-mining hashrate, and hashrate changes is
    // that 30MH/s seems more or less right, so we cap it there for the first WINDOW blocks to
    // prevent too-long blocks right after the fork.
    if (mode == difficulty_calc_mode::hf12_override)
        return std::min(next_difficulty, 30'000'000 * uint64_t(target_seconds));
    if (mode == difficulty_calc_mode::hf16_override)
        return std::min(next_difficulty, PULSE_FIXED_DIFFICULTY);

    return next_difficulty;
}
}  // namespace cryptonote
