// Copyright (c) 2014-2019, The Monero Project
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

#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "cryptonote_config.h"

namespace crypto {
struct hash;
}

namespace cryptonote {
typedef std::uint64_t difficulty_type;

/**
 * @brief checks if a hash fits the given difficulty
 *
 * The hash passes if (hash * difficulty) < 2^256.
 * Phrased differently, if (hash * difficulty) fits without overflow into
 * the least significant 256 bits of the 320 bit multiplication result.
 *
 * @param hash the hash to check
 * @param difficulty the difficulty to check against
 *
 * @return true if valid, else false
 */
bool check_hash(const crypto::hash& hash, difficulty_type difficulty);

// Add one timestamp and difficulty to the input arrays, trimming down the
// array if necessary for usage in next_difficulty_v2.
void add_timestamp_and_difficulty(
        cryptonote::network_type nettype,
        uint64_t chain_height,
        std::vector<uint64_t>& timestamps,
        std::vector<difficulty_type>& difficulties,
        uint64_t timestamp,
        uint64_t cumulative_difficulty);

inline constexpr difficulty_type PULSE_FIXED_DIFFICULTY = 1'000'000;

// We cap the difficulty on devnet to this, so that it's easier to restart the network or kick it in
// case of a pulse failure.
inline constexpr difficulty_type DEVNET_DIFF_CAP = 2000;

enum struct difficulty_calc_mode {
    use_old_lwma,
    hf12_override,
    hf16_override,
    devnet,
    normal,
};

difficulty_calc_mode difficulty_mode(network_type nettype, uint64_t height);

// The LWMA difficulty of the block at `height` on `nettype`, from the timestamps and cumulative
// difficulties of the window of blocks before it (the first DIFFICULTY_WINDOW + 1 of those given):
//
//     ⌊ N·T·k·0.998 / (Σ i·t_i) / (Σ 1/D_i) ⌋,   k = N(N+1)/2,
//
// over the window's N solve times t_i (at most 7T, and for use_old_lwma at least -7T) and
// difficulties D_i, with T the target block time.  It is computed in integers: each 1/D_i rounded
// down to a multiple of 2^-120, their sum to its top 64 bits, and the quotient down; a weighted
// average solve time (Σ i·t_i)/k that rounds to less than T/20 (or 1 second, for a T under 20)
// counts as that.  The result is at least 1, and capped as `mode` says.  On mainnet, at the heights
// in double_rounding::LWMA_DIFFICULTY_ROUNDED_UP, it is one more: the double arithmetic that
// originally computed it rounded differently there.
difficulty_type next_difficulty_v2(
        std::vector<std::uint64_t> timestamps,
        std::vector<difficulty_type> cumulative_difficulties,
        size_t target_seconds,
        difficulty_calc_mode mode,
        network_type nettype,
        uint64_t height);
}  // namespace cryptonote
