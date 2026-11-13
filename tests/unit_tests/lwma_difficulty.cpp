#include <random>
#include <vector>

#include "cryptonote_basic/difficulty.h"
#include "cryptonote_config.h"
#include "gtest/gtest.h"

namespace {
// The difficulty window that the daemon builds for a block, from the first window block's timestamp
// and cumulative difficulty and each window block's offsets from those.
struct mainnet_window {
  uint64_t height, ts0, cd0;
  std::vector<uint64_t> ts_offsets, cd_offsets;
  uint64_t expected;
};
}

// The LWMA is computed with doubles, and every node must get exactly the difficulty that x86-64
// gets (which the chain was built with).  x87 extended precision (32-bit x86) gets these two
// mainnet blocks' difficulties wrong by one (and, with its own cumulative difficulties, 14 more
// blocks after them, leaving every later cumulative difficulty 6 lower).
TEST(difficulty, lwma_exact)
{
  const mainnet_window windows[] = {
    {388772, 1572074544, 3469822476361131,
     {0, 167, 228, 257, 321, 367, 372, 440, 450, 592, 1063, 1071, 1147, 1174, 1331, 1725, 1901, 2006, 2019, 2337, 2346, 2360, 2484, 2651, 3058, 3067, 3184, 3416, 3457, 3651, 3659, 3690, 3731, 3786, 3850, 3885, 3915, 3967, 4022, 4330, 4490, 4704, 4828, 4836, 5167, 5296, 5300, 5311, 5326, 5403, 5462, 5589, 5859, 5866, 6011, 6099, 6148, 6182, 6193, 6811, 6851},
     {0, 5969848321, 11759343235, 17486017523, 23293372491, 29228431068, 35245382474, 41373763677, 47685315754, 54079340187, 60672205884, 67223290291, 73184576861, 79334617206, 85547551041, 91919681790, 98224117335, 104087339969, 109877131340, 115690937231, 121669903822, 127338470419, 133174265431, 139170146591, 145158350111, 151070943188, 156570666358, 162229591521, 167889975326, 173394467623, 179013520345, 184526586868, 190197722435, 195997065348, 201912067138, 207934284474, 214043686366, 220304188122, 226731722420, 233290026473, 239971154669, 246287094163, 252530163470, 258612229498, 264692462039, 270971027114, 276887809462, 282785709741, 288877083544, 295155622338, 301629584607, 308187090188, 314868387161, 321535230644, 327904957959, 334499720998, 341038214595, 347638414014, 354378649936, 361297736121, 368457870629},
     6152014664},
    {422178, 1576099194, 3673020761780921,
     {0, 81, 168, 172, 287, 1180, 1395, 1500, 1633, 1659, 1712, 1753, 1906, 1971, 1986, 2025, 2125, 2136, 2150, 2355, 2416, 2421, 2633, 2707, 2712, 3256, 3310, 3488, 3562, 3802, 3855, 4021, 4073, 4151, 4295, 4305, 4339, 4594, 4651, 4654, 4705, 5185, 5503, 5599, 5614, 5618, 5710, 5720, 6005, 6091, 6101, 6205, 6264, 6336, 6386, 6475, 6492, 6511, 6560, 6590, 6651},
     {0, 4518855838, 9143709112, 13820651551, 18546019137, 23451677453, 28359261378, 32318921171, 36194736327, 40088815617, 43969190123, 47946459822, 51989257398, 56121233498, 60212318001, 64368617258, 68650609198, 73031118306, 77436416839, 81987847937, 86687464583, 91262045836, 95920279961, 100744320935, 105422442695, 110168225917, 115088399989, 119411700058, 123823277276, 128162472368, 132562038811, 136816309030, 141154030585, 145433635028, 149795769775, 154210637380, 158595590604, 163119101393, 167755168311, 172204626338, 176739851622, 181435542560, 186228406389, 190540719104, 194637071469, 198764344070, 203009641072, 207377445381, 211780149619, 216325300682, 220658813395, 225037871630, 229554783378, 234092297823, 238712164342, 243395225781, 248170995429, 252992068469, 257968316568, 263102631290, 268355016294},
     5408797316},
  };
  for (const auto& w : windows) {
    std::vector<uint64_t> timestamps, cumulative_difficulties;
    for (auto t : w.ts_offsets)
      timestamps.push_back(w.ts0 + t);
    for (auto c : w.cd_offsets)
      cumulative_difficulties.push_back(w.cd0 + c);
    EXPECT_EQ(
        cryptonote::next_difficulty_v2(
            timestamps,
            cumulative_difficulties,
            120,
            cryptonote::difficulty_mode(cryptonote::network_type::MAINNET, w.height)),
        w.expected)
        << "at height " << w.height;
  }

  // FNV-1a over the little-endian difficulties of a fixed set of pseudo-random windows, in both
  // LWMA modes, as computed on x86-64.
  std::mt19937_64 rng{777};
  std::vector<uint64_t> timestamps(60), cumulative_difficulties(60);
  uint64_t hash = 0xcbf29ce484222325;
  for (int n = 0; n < 200000; n++) {
    uint64_t base = uint64_t{1000000} << (rng() % 20);
    uint64_t t = 1500000000, c = 1000000000;
    for (int i = 0; i < 60; i++) {
      timestamps[i] = t;
      cumulative_difficulties[i] = c;
      t += rng() % 400;
      c += base + rng() % base;
    }
    uint64_t d = cryptonote::next_difficulty_v2(
        timestamps,
        cumulative_difficulties,
        120,
        n % 2 ? cryptonote::difficulty_calc_mode::use_old_lwma
              : cryptonote::difficulty_calc_mode::normal);
    for (int i = 0; i < 8; i++) {
      hash ^= (d >> (8 * i)) & 0xff;
      hash *= 0x100000001b3;
    }
  }
  EXPECT_EQ(hash, 0xda7c77763dbe13ab);
}
