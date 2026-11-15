// Copyright (c) 2017-2018, The Monero Project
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

#include <cstdint>
#include <gtest/gtest.h>
#include <sodium/crypto_sign.h>
#include <memory>
#include <sstream>
#include <string>

#include "common/guts.h"
#include "common/string_util.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"

namespace
{
  constexpr const std::array<uint8_t, 64> source = {
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea,
    0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
    0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea
  };

  constexpr std::string_view hex_full =
    "8b655970153799af2aeadc9ff1add0ea6c7251d54154cfa92c173a0dd39c1f94"
    "6c7251d54154cfa92c173a0dd39c1f948b655970153799af2aeadc9ff1add0ea"sv;

  template <size_t Size, std::enable_if_t<(2*Size <= hex_full.size()), int> = 0>
  constexpr std::string_view hex_data = hex_full.substr(0, 2*Size);


  template <typename T>
  T shove_into() {
    T val;
    static_assert(alignof(T) <= alignof(size_t), "T must have size_t (or smaller) alignment");
    static_assert(sizeof(T) <= source.size(), "T is too large for this test");

    std::memcpy(&val, source.data(), sizeof(T));
    return val;
  }
}

TEST(Crypto, Format)
{
  EXPECT_EQ("{}"_format(shove_into<crypto::hash8>()), "{}"_format(hex_data<8>));
  EXPECT_EQ("{}"_format(shove_into<crypto::hash>()), "{}"_format(hex_data<32>));
  EXPECT_EQ("{}"_format(shove_into<crypto::public_key>()), "{}"_format(hex_data<32>));
  EXPECT_EQ("{}"_format(shove_into<crypto::signature>()), "{}"_format(hex_data<64>));
  EXPECT_EQ("{}"_format(shove_into<crypto::key_derivation>()), "{}"_format(hex_data<32>));
  EXPECT_EQ("{}"_format(shove_into<crypto::key_image>()), "{}"_format(hex_data<32>));
}

TEST(Crypto, null_keys)
{
  char zero[32];
  memset(zero, 0, 32);
  ASSERT_EQ(memcmp(crypto::null<crypto::secret_key>.data(), zero, 32), 0);
  ASSERT_EQ(memcmp(crypto::null<crypto::public_key>.data(), zero, 32), 0);
  ASSERT_EQ(memcmp(crypto::public_key{}.data(), zero, 32), 0);
  ASSERT_EQ(memcmp(crypto::secret_key{}.data(), zero, 32), 0);
}

TEST(Crypto, equality)
{
  crypto::public_key pk1{};
  std::copy(source.data(), source.data() + 32, pk1.begin());
  ASSERT_EQ("{}"_format(pk1), "{}"_format(hex_full.substr(0, 64)));
  crypto::public_key pk2 = pk1;
  ASSERT_EQ(tools::view_guts(pk1), tools::view_guts(pk2));
  EXPECT_EQ(pk1, pk2);
  crypto::public_key pk3;
  std::copy(source.data(), source.data() + 32, pk3.begin());
  ASSERT_EQ(tools::view_guts(pk1), tools::view_guts(pk3));
  EXPECT_EQ(pk1, pk3);
  pk3.zero();
  ASSERT_EQ("{}"_format(pk3), "{:064x}"_format(0));
  ASSERT_NE(tools::view_guts(pk1), tools::view_guts(pk3));
  EXPECT_NE(pk1, pk3);
  EXPECT_LT(pk3, pk1);

  std::copy(source.data() + 32, source.data() + 64, pk2.begin());
  ASSERT_EQ("{}"_format(pk2), "{}"_format(hex_full.substr(64)));
  EXPECT_NE(pk1, pk2);
  EXPECT_LT(pk2, pk1);
  EXPECT_FALSE(pk1 == pk2);
  EXPECT_FALSE(pk1 < pk2);
}

TEST(Crypto, verify_32)
{
  // all bytes are treated the same, so we can brute force just one byte
  unsigned char k0[32] = {0}, k1[32] = {0};
  for (unsigned int i0 = 0; i0 < 256; ++i0)
  {
    k0[0] = i0;
    for (unsigned int i1 = 0; i1 < 256; ++i1)
    {
      k1[0] = i1;
      ASSERT_EQ(!crypto_verify_32(k0, k1), i0 == i1);
    }
  }
}

TEST(Crypto, x25519_to_ed25519_round_trip) {
    for (int i = 0; i < 1000; i++) {
        crypto::ed25519_public_key pk;
        crypto::ed25519_secret_key sk;
        crypto_sign_ed25519_keypair(pk.data(), sk.data());
        crypto::x25519_public_key xpk;
        ASSERT_EQ(crypto_sign_ed25519_pk_to_curve25519(xpk.data(), pk.data()), 0);

        auto candidates = crypto::x25519_to_ed25519_candidates(xpk);
        EXPECT_TRUE(candidates[0] == pk || candidates[1] == pk);
        EXPECT_EQ(candidates[0][31] & 0x80, 0);
        auto flipped = candidates[0];
        flipped[31] |= 0x80;
        EXPECT_EQ(candidates[1], flipped);
    }
}

TEST(Crypto, x25519_to_ed25519_vectors) {
    // Computed independently with plain big-integer arithmetic in Python: y = (u - 1) / (u + 1)
    // mod 2^255 - 19, with u read little-endian with its top bit ignored, and 1/0 taken as 0.  (u = 9,
    // the X25519 base point, gives the Ed25519 base point.)  libsession-util's
    // session::xed25519::pubkey gives the same for each.
    struct vector {
        const char* what;
        std::string_view u;
        std::string_view y;
    };
    const vector vectors[] = {
            {"u = 0",
             "0000000000000000000000000000000000000000000000000000000000000000",
             "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
            {"u = 1",
             "0100000000000000000000000000000000000000000000000000000000000000",
             "0000000000000000000000000000000000000000000000000000000000000000"},
            {"u = 9 (the X25519 base point)",
             "0900000000000000000000000000000000000000000000000000000000000000",
             "5866666666666666666666666666666666666666666666666666666666666666"},
            {"u = 9 with the top bit set",
             "0900000000000000000000000000000000000000000000000000000000000080",
             "5866666666666666666666666666666666666666666666666666666666666666"},
            {"u = p - 1",
             "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
             "0000000000000000000000000000000000000000000000000000000000000000"},
            {"u = p + 2 (non-canonical)",
             "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
             "4955555555555555555555555555555555555555555555555555555555555555"},
            {"arbitrary u",
             "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
             "62966d062ebdc2010683a00f23f9d8833d8ae87586dff5dc8baac4b7ffaade22"},
            {"arbitrary u with the top bit set",
             "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a4ff",
             "387c83475eccc07a290dc13bcae8cafc4e296a5c42b5e305f2be2637a9827212"},
    };
    for (const auto& v : vectors) {
        auto candidates =
                crypto::x25519_to_ed25519_candidates(tools::make_from_hex_guts<crypto::x25519_public_key>(v.u));
        auto y = tools::make_from_hex_guts<crypto::ed25519_public_key>(v.y);
        EXPECT_EQ(candidates[0], y) << v.what;
        y[31] |= 0x80;
        EXPECT_EQ(candidates[1], y) << v.what;
    }
}
