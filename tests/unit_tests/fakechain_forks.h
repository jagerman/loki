#pragma once

#include <utility>
#include <vector>

#include "cryptonote_basic/hardfork.h"

namespace test {

// Replaces FAKECHAIN's hard forks for the object's lifetime.
struct fakechain_forks {
    std::vector<cryptonote::hard_fork> saved = cryptonote::fakechain_hardforks;

    explicit fakechain_forks(std::vector<cryptonote::hard_fork> forks) {
        cryptonote::fakechain_hardforks = std::move(forks);
    }
    ~fakechain_forks() { cryptonote::fakechain_hardforks = saved; }

    fakechain_forks(const fakechain_forks&) = delete;
    fakechain_forks& operator=(const fakechain_forks&) = delete;
};

// HF7 from the start, then HF23 from `hf23_height`.
inline std::vector<cryptonote::hard_fork> hf23_at(uint64_t hf23_height) {
    return {{cryptonote::hf::hf7, 0, 0, 0}, {cryptonote::hf::hf23_larger_pulse, 0, hf23_height, 0}};
}

}  // namespace test
