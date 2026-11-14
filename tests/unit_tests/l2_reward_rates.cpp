#include <gtest/gtest.h>
#include <oxenc/hex.h>

#include <sstream>
#include <string>
#include <string_view>

using namespace std::literals;

#include "common/uint128_format.h"
#include "l2_tracker/l2_tracker.h"
#include "l2_tracker/l2_tracker_proxy.h"
#include "serialization/binary_archive.h"

namespace {

using eth::currency_rate;
using oxen::uint128;

// A 32-byte ABI word: `hex` right-aligned (left-padded with zeros)
std::string word(std::string_view hex) {
    return std::string(64 - hex.size(), '0') + std::string{hex};
}

std::optional<std::vector<currency_rate>> parse(const std::string& hex) {
    std::vector<std::byte> abi(hex.size() / 2);
    oxenc::from_hex(hex.begin(), hex.end(), abi.begin());
    return eth::parse_reward_rates(abi);
}

eth::address token(std::string_view hex) {
    eth::address a;
    oxenc::from_hex(hex.begin(), hex.end(), a.data());
    return a;
}

constexpr auto SESH = "10ea9e5303670331bdddfa66a4cea47dae4fcf3b"sv;
constexpr auto FOLD = "0123456789abcdef0123456789abcdef01234567"sv;

TEST(l2_reward_rates, parse) {
    // Two currencies (as rewardRates() returns them)
    auto rates =
            parse(word("20") + word("2") + word(SESH) + word("2b5e3af16b1880000") + word(FOLD) +
                  word("1"));
    ASSERT_TRUE(rates);
    EXPECT_EQ(
            *rates,
            (std::vector<currency_rate>{
                    {token(SESH), uint128{0x2u, 0xb5e3af16b1880000u}},
                    {token(FOLD), uint128{1u}}}));

    // None, as an empty array or an empty result
    EXPECT_EQ(parse(word("20") + word("0")), std::vector<currency_rate>{});
    EXPECT_EQ(parse(""), std::vector<currency_rate>{});

    // The largest rate that fits, and one that doesn't (which reads as 0)
    rates =
            parse(word("20") + word("2") + word(SESH) + word(std::string(32, 'f')) + word(FOLD) +
                  "01" + std::string(62, '0'));
    ASSERT_TRUE(rates);
    EXPECT_EQ(rates->at(0).per_block, (uint128{~uint64_t{0}, ~uint64_t{0}}));
    EXPECT_EQ(rates->at(1).per_block, uint128{});

    // A token listed twice is read from its first entry
    rates = parse(word("20") + word("2") + word(SESH) + word("5") + word(SESH) + word("7"));
    ASSERT_TRUE(rates);
    EXPECT_EQ(*rates, (std::vector<currency_rate>{{token(SESH), uint128{5u}}}));
}

TEST(l2_reward_rates, read_from_just_before_hf23) {
    using cryptonote::network_type;
    // localdev's first HF23 block is 300: the reading starts while block 299 is the next one
    EXPECT_FALSE(eth::reads_currency_rates(network_type::LOCALDEV, 0));
    EXPECT_FALSE(eth::reads_currency_rates(network_type::LOCALDEV, 298));
    EXPECT_TRUE(eth::reads_currency_rates(network_type::LOCALDEV, 299));
    EXPECT_TRUE(eth::reads_currency_rates(network_type::LOCALDEV, 300));
    EXPECT_TRUE(eth::reads_currency_rates(network_type::LOCALDEV, 100'000));

    // Never on a network with no HF23 scheduled
    EXPECT_FALSE(eth::reads_currency_rates(network_type::MAINNET, 100'000'000));
    EXPECT_FALSE(eth::reads_currency_rates(network_type::DEVNET, 100'000'000));
}

TEST(l2_reward_rates, parse_rejects_malformed) {
    EXPECT_FALSE(parse(word("20")));                                  // No length
    EXPECT_FALSE(parse(word("20") + word("1") + word(SESH)));         // Truncated element
    EXPECT_FALSE(parse(word("20") + word("1") + word(SESH) + "00"));  // Not whole words
    EXPECT_FALSE(parse(word("21") + word("0")));                      // Misaligned offset
    EXPECT_FALSE(parse(word("40") + word("0")));                      // Offset past the end
    EXPECT_FALSE(parse(word("20") + word("ffffffffffffffff")));       // Huge length
    EXPECT_FALSE(parse(word("20") + "01" + std::string(62, '0')));    // Length too big for 64 bits
    // An address word with bits above the 20-byte address
    EXPECT_FALSE(parse(
            word("20") + word("1") + "01" + std::string(22, '0') + std::string{SESH} + word("1")));
}

eth::L2State sample_state() {
    eth::L2State s;
    s.chain_id = 42161;
    s.rewards_contract = "0xabc";
    s.latest_height = 1000;
    s.synced_height = 990;
    s.reward_rate[960] = 123;
    s.reward_rates[960] = {{token(SESH), uint128{5u}}, {token(FOLD), uint128{1u, 2u}}};
    s.reward_rates[720] = {};
    return s;
}

eth::L2State round_trip(eth::L2State s, uint8_t version) {
    s.version = version;
    std::ostringstream os;
    serialization::binary_archiver out{os};
    serialization::serialize(out, s);
    std::istringstream is{os.str()};
    serialization::binary_unarchiver in{is};
    eth::L2State back;
    serialization::serialize(in, back);
    return back;
}

TEST(l2_reward_rates, state_serialization) {
    const auto s = sample_state();
    auto v2 = round_trip(s, 2);
    EXPECT_EQ(v2.version, 2);
    EXPECT_EQ(v2.reward_rate, s.reward_rate);
    EXPECT_EQ(v2.reward_rates, s.reward_rates);

    // A version 1 state (as an older proxy sends) has no readings of the currencies: they are
    // unknown, not none
    auto v1 = round_trip(s, 1);
    EXPECT_EQ(v1.version, 1);
    EXPECT_EQ(v1.reward_rate, s.reward_rate);
    EXPECT_TRUE(v1.reward_rates.empty());

    auto future = s;
    future.version = eth::L2State::MAX_VERSION + 1;
    std::ostringstream os;
    serialization::binary_archiver out{os};
    serialization::serialize(out, future);
    std::istringstream is{os.str()};
    serialization::binary_unarchiver in{is};
    eth::L2State back;
    EXPECT_THROW(serialization::serialize(in, back), std::runtime_error);
}

}  // namespace
