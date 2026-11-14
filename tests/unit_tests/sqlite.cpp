// Copyright (c) 2021, The Oxen Project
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

#include <gtest/gtest.h>

#include <algorithm>
#include <cctype>
#include <map>
#include <optional>
#include <tuple>

#include "blockchain_db/sqlite/reward_weights.h"
#include "blockchain_db/sqlite/rewards_db.h"
#include "blockchain_db/sqlite/snapshots.h"
#include "common/format.h"
#include "common/guts.h"
#include "common/uint128.h"
#include "crypto/literals.h"
#include "cryptonote_core/oxen_name_system.h"
#include "oxen_economy.h"

#include "../rewards_db_test.h"
#include "fakechain_forks.h"

namespace {

bool has_table(session::sqlite::Database& db, std::string_view name) {
  return db.conn().table_exists(name);
}

std::optional<int64_t> int_property(session::sqlite::Database& db, std::string_view key) {
  return db.conn().prepared_maybe_get<int64_t>("SELECT value FROM properties WHERE key = ?", key);
}

std::optional<oxen::uint128> stored_blob_amount(session::sqlite::Database& db, const std::string& query) {
  for (auto b : db.conn().prepared_results<session::sqlite::blob>(query))
    return oxen::from_be_minimal(b);
  return std::nullopt;
}

// The lifetime_rewards of the (only) snapshot row at `height`
std::optional<oxen::uint128> lifetime_rewards_at(session::sqlite::Database& db, int64_t height) {
  return stored_blob_amount(db, "SELECT lifetime_rewards FROM rewards_snapshots WHERE height = {}"_format(height));
}

// The rewards tables as version 1 (11.7 releases) had them
constexpr auto V1_REWARDS_TABLES = R"(
CREATE TABLE properties (key TEXT PRIMARY KEY, value ANY) STRICT;
INSERT INTO properties (key, value) VALUES ('rewards_fixup_version', 2);
CREATE TABLE rewards_snapshot_heights (height INTEGER PRIMARY KEY) STRICT;
CREATE TABLE rewards_snapshots (
  height                     INTEGER NOT NULL REFERENCES rewards_snapshot_heights(height) ON DELETE CASCADE,
  address                    BLOB NOT NULL,
  amount                     INTEGER NOT NULL,
  payout_offset              INTEGER,
  lifetime_locked_stakes     INTEGER NOT NULL,
  lifetime_unlocked_stakes   INTEGER NOT NULL,
  lifetime_liquidated_stakes INTEGER NOT NULL,
  lifetime_rewards           INTEGER NOT NULL,
  PRIMARY KEY(height, address)
  CHECK(amount >= 0)
) STRICT, WITHOUT ROWID;
CREATE TABLE delayed_payments(
  eth_address        BLOB    NOT NULL,
  amount             INTEGER NOT NULL,
  payout_height      INTEGER NOT NULL,
  height             INTEGER NOT NULL,
  block_height       INTEGER NOT NULL,
  block_tx_index     INTEGER NOT NULL,
  contributor_index  INTEGER NOT NULL,
  liquidation_amount INTEGER NOT NULL DEFAULT 0,
  UNIQUE(block_height, block_tx_index, contributor_index)
) STRICT;
CREATE INDEX delayed_payments_height_idx ON delayed_payments(height);
CREATE INDEX delayed_payments_payout_height_idx ON delayed_payments(payout_height);
CREATE INDEX delayed_payments_eth_address_idx ON delayed_payments(eth_address);
INSERT INTO rewards_snapshot_heights VALUES (900), (1000);
-- An OXEN batch balance (from before HF21)
INSERT INTO rewards_snapshots VALUES (900,
  x'00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007',
  5000, 3, 0, 0, 0, 0);
INSERT INTO rewards_snapshots VALUES
  (1000, x'0123456789012345678901234567890123456789', 150, NULL, 300, 100, 0, 50),
  (1000, x'abcdefabcdefabcdefabcdefabcdefabcdefabcd', 7, NULL, 0, 0, 0, 7);
INSERT INTO delayed_payments VALUES
  (x'0123456789012345678901234567890123456789', 200, 1100, 990, 77, 1, 0, 20);
)";

}

// A sqlite.db as left by 11.4+ releases: the live values, with copies at recent and archive heights,
// the height in batch_db_info, and the fixup version in PRAGMA user_version.
TEST(SQLITE, LegacyRewardsUpgrade)
{
  session::sqlite::Database sql{":memory:"};
  sql.conn().sql.exec(R"(
CREATE TABLE batched_payments_accrued(
  address BLOB NOT NULL, amount INTEGER NOT NULL DEFAULT 0, payout_offset INTEGER,
  lifetime_locked_stakes INTEGER NOT NULL DEFAULT 0, lifetime_unlocked_stakes INTEGER NOT NULL DEFAULT 0,
  lifetime_liquidated_stakes INTEGER NOT NULL DEFAULT 0, lifetime_rewards INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(address) CHECK(amount >= 0));
CREATE TABLE batched_payments_accrued_recent(
  address BLOB NOT NULL, amount INTEGER NOT NULL DEFAULT 0, payout_offset INTEGER,
  height INTEGER NOT NULL DEFAULT 0,
  lifetime_locked_stakes INTEGER NOT NULL DEFAULT 0, lifetime_unlocked_stakes INTEGER NOT NULL DEFAULT 0,
  lifetime_liquidated_stakes INTEGER NOT NULL DEFAULT 0, lifetime_rewards INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(height, address) CHECK(amount >= 0));
CREATE TABLE batched_payments_accrued_archive(
  address BLOB NOT NULL, amount INTEGER NOT NULL DEFAULT 0, payout_offset INTEGER,
  height INTEGER NOT NULL DEFAULT 0,
  lifetime_locked_stakes INTEGER NOT NULL DEFAULT 0, lifetime_unlocked_stakes INTEGER NOT NULL DEFAULT 0,
  lifetime_liquidated_stakes INTEGER NOT NULL DEFAULT 0, lifetime_rewards INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(height, address) CHECK(amount >= 0));
CREATE TABLE batch_db_info(height INTEGER NOT NULL);
INSERT INTO batch_db_info(height) VALUES(1234);
CREATE TRIGGER make_recent AFTER UPDATE ON batch_db_info FOR EACH ROW BEGIN SELECT 1; END;
INSERT INTO batched_payments_accrued (address, amount, lifetime_rewards)
  VALUES (x'0123456789012345678901234567890123456789', 42, 42);
INSERT INTO batched_payments_accrued_recent (address, amount, height, lifetime_rewards)
  VALUES (x'0123456789012345678901234567890123456789', 40, 1200, 40),
         (x'0123456789012345678901234567890123456789', 41, 1233, 41);
INSERT INTO batched_payments_accrued_archive (address, amount, height, lifetime_rewards)
  VALUES (x'0123456789012345678901234567890123456789', 30, 1000, 30);
PRAGMA user_version = 1;
)");

  cryptonote::RewardsDB rewardsDB(cryptonote::network_type::FAKECHAIN, sql);

  EXPECT_EQ(rewardsDB.height, 1234);
  for (auto old : {"batch_db_info", "batch_db_height", "batched_payments_accrued",
                   "batched_payments_accrued_recent", "batched_payments_accrued_archive"})
    EXPECT_FALSE(has_table(sql, old)) << old;
  EXPECT_EQ(sql.conn().prepared_get<int>(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger'"), 0);
  EXPECT_EQ(int_property(sql, "rewards_fixup_version"), 1);

  // The live values become the snapshot at their height, the archived ones snapshots at theirs,
  // and the recent ones too, but only at heights the SN list stores its state at.
  std::vector<int64_t> heights;
  for (auto h : sql.conn().prepared_results<int64_t>(
           "SELECT height FROM rewards_snapshot_heights ORDER BY height"))
    heights.push_back(h);
  EXPECT_EQ(heights, (std::vector<int64_t>{1000, 1200, 1234}));
  EXPECT_EQ(lifetime_rewards_at(sql, 1200), oxen::uint128{40});
  EXPECT_EQ(int_property(sql, "rewards_schema_version"), 2);

  auto rows = rewardsDB.get_accrued_rows();
  EXPECT_TRUE(rows.oxen.empty());
  ASSERT_EQ(rows.lifetime.size(), 1);
  EXPECT_EQ(rows.lifetime[0].first.currency, cryptonote::SESH_CURRENCY);
  EXPECT_EQ(rows.lifetime[0].second.lifetime_rewards, oxen::uint128{42});
}

// A database with the version 1 tables gets the current ones: the lifetime rows as SESH, without
// their amount, with the address in `addresses`; the OXEN batch balances in their own table; the
// delayed payments as SESH.
TEST(SQLITE, RewardsV1Upgrade)
{
  session::sqlite::Database sql{":memory:"};
  sql.conn().sql.exec(V1_REWARDS_TABLES);
  cryptonote::RewardsDB rewardsDB(cryptonote::network_type::FAKECHAIN, sql);
  auto conn = sql.conn();

  EXPECT_EQ(rewardsDB.height, 1000);
  EXPECT_EQ(int_property(sql, "rewards_schema_version"), 2);
  EXPECT_EQ(int_property(sql, "rewards_fixup_version"), 2);
  for (auto old : {"rewards_snapshots_v1", "delayed_payments_v1"})
    EXPECT_FALSE(has_table(sql, old)) << old;
  ASSERT_TRUE(has_table(sql, "rewards_carry"));
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_carry"), 0);
  EXPECT_FALSE(conn.index_exists("delayed_payments_eth_address_idx"));
  for (auto idx : {"delayed_payments_height_idx", "delayed_payments_payout_height_idx",
                   "delayed_payments_address_idx"})
    EXPECT_TRUE(conn.index_exists(idx)) << idx;

  const auto& netconf = cryptonote::get_config(cryptonote::network_type::FAKECHAIN);
  std::vector<std::tuple<int64_t, std::string, int64_t>> currencies;
  for (auto [id, addr, h] : conn.prepared_results<int64_t, std::string, int64_t>(
           "SELECT id, '0x' || lower(hex(address)), height FROM currencies ORDER BY id"))
    currencies.emplace_back(id, addr, h);
  auto lower = [](std::string_view s) {
    std::string r{s};
    std::ranges::transform(r, r.begin(), [](char c) { return std::tolower(c); });
    return r;
  };
  EXPECT_EQ(currencies, (std::vector<std::tuple<int64_t, std::string, int64_t>>{
                            {0, lower(netconf.ETHEREUM_SESH_TOKEN), 0},
                            {1, lower(netconf.ETHEREUM_FOLD_TOKEN), 0}}));

  // The OXEN row, with its amount and offset; it isn't loaded, being below the newest snapshot
  EXPECT_EQ((conn.prepared_get<int64_t, int64_t, int64_t>(
                "SELECT height, amount, payout_offset FROM rewards_snapshots_oxen")),
            (std::tuple<int64_t, int64_t, int64_t>{900, 5000, 3}));

  // The lifetime rows, as minimal blobs (an empty one for 0)
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_snapshots WHERE currency = 0"), 2);
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_snapshots WHERE currency != 0"), 0);
  EXPECT_EQ(conn.prepared_get<int>(
                "SELECT length(lifetime_liquidated_stakes) FROM rewards_snapshots s"
                " JOIN addresses a ON a.id = s.address"
                " WHERE a.address = x'0123456789012345678901234567890123456789'"),
            0);
  EXPECT_EQ(conn.prepared_get<std::string>(
                "SELECT hex(lifetime_locked_stakes) FROM rewards_snapshots s"
                " JOIN addresses a ON a.id = s.address"
                " WHERE a.address = x'0123456789012345678901234567890123456789'"),
            "012C");
  // The delayed payment's address is the same row
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM addresses"), 2);
  EXPECT_EQ(conn.prepared_get<std::string>("SELECT hex(amount) || '/' || hex(liquidation_amount)"
                                           " FROM delayed_payments WHERE currency = 0"),
            "C8/14");

  auto rows = rewardsDB.get_accrued_rows();
  EXPECT_TRUE(rows.oxen.empty());
  ASSERT_EQ(rows.lifetime.size(), 2);
  const auto& [key, row] = rows.lifetime[0];
  using namespace crypto::literals;
  EXPECT_EQ(std::get<eth::address>(key.address), "0x0123456789012345678901234567890123456789"_eth);
  EXPECT_EQ(key.currency, cryptonote::SESH_CURRENCY);
  EXPECT_EQ(row, (cryptonote::lifetime_row{.lifetime_locked_stakes = 300,
                                            .lifetime_unlocked_stakes = 100,
                                            .lifetime_liquidated_stakes = 0,
                                            .lifetime_rewards = 50}));
  auto delayed = rewardsDB.get_delayed_payments();
  ASSERT_EQ(delayed.size(), 1);
  EXPECT_EQ(delayed[0].currency, cryptonote::SESH_CURRENCY);
  EXPECT_EQ(delayed[0].amount, 200u);
  EXPECT_EQ(delayed[0].liquidation, 20u);

  // Opening it again changes nothing
  cryptonote::RewardsDB again(cryptonote::network_type::FAKECHAIN, sql);
  EXPECT_EQ(again.get_accrued_rows().lifetime, rows.lifetime);
}

// A version 1 table holding a value that the current ones can't (a negative amount) fails the
// upgrade, naming it, and leaves the tables as they were.
TEST(SQLITE, RewardsV1UpgradeRejectsNegative)
{
  session::sqlite::Database sql{":memory:"};
  auto conn = sql.conn();
  conn.sql.exec(V1_REWARDS_TABLES);
  conn.sql.exec("UPDATE rewards_snapshots SET lifetime_rewards = -1 WHERE amount = 7");
  try {
    cryptonote::RewardsDB rewardsDB(cryptonote::network_type::FAKECHAIN, sql);
    FAIL() << "the upgrade didn't fail";
  } catch (const std::exception& e) {
    EXPECT_NE(std::string_view{e.what()}.find("rewards_snapshots.lifetime_rewards holds a negative value"),
              std::string_view::npos)
        << e.what();
  }
  EXPECT_EQ(int_property(sql, "rewards_schema_version"), std::nullopt);
  EXPECT_FALSE(has_table(sql, "currencies"));
  EXPECT_FALSE(has_table(sql, "rewards_snapshots_oxen"));
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_snapshots WHERE amount = 150"), 1);
  EXPECT_TRUE(conn.index_exists("delayed_payments_eth_address_idx"));
}

// Amounts are stored as minimal-length blobs, of up to 128 bits; any other stored form fails the
// load, naming where it is.
TEST(SQLITE, RewardsStoredAmounts)
{
  session::sqlite::Database sql{":memory:"};
  std::optional<cryptonote::RewardsDB> rewardsDB;
  rewardsDB.emplace(cryptonote::network_type::FAKECHAIN, sql);
  auto conn = sql.conn();
  const auto big = oxen::uint128{1u, 5u};  // 2^64 + 5
  conn.prepared_exec("INSERT INTO rewards_snapshot_heights (height) VALUES (10)");
  conn.prepared_exec("INSERT INTO addresses (id, address) VALUES (1, x'0123456789012345678901234567890123456789')");
  conn.prepared_exec(
      "INSERT INTO rewards_snapshots VALUES (10, 1, 0, x'', x'', x'', ?)",
      oxen::to_be_minimal(big).span());
  rewardsDB.emplace(cryptonote::network_type::FAKECHAIN, sql);
  ASSERT_EQ(rewardsDB->get_accrued_rows().lifetime.size(), 1);
  EXPECT_EQ(rewardsDB->get_accrued_rows().lifetime[0].second.lifetime_rewards, big);
  rewardsDB.reset();

  for (std::string_view bad : {"x'0001'", "x'0102030405060708090a0b0c0d0e0f1011'"}) {
    conn.sql.exec("UPDATE rewards_snapshots SET lifetime_unlocked_stakes = {}"_format(bad));
    try {
      cryptonote::RewardsDB r(cryptonote::network_type::FAKECHAIN, sql);
      ADD_FAILURE() << bad << " was accepted";
    } catch (const std::exception& e) {
      EXPECT_NE(std::string_view{e.what()}.find("Invalid stored amount in rewards_snapshots.lifetime_unlocked_stakes"),
                std::string_view::npos)
          << e.what();
    }
  }
}

// The rewards tables' foreign keys are enforced (as they are on every session::sqlite connection).
TEST(SQLITE, RewardsForeignKeys)
{
  session::sqlite::Database sql{":memory:"};
  cryptonote::RewardsDB rewardsDB(cryptonote::network_type::FAKECHAIN, sql);
  auto conn = sql.conn();
  EXPECT_EQ(conn.prepared_get<int>("PRAGMA foreign_keys"), 1);
  conn.prepared_exec("INSERT INTO rewards_snapshot_heights (height) VALUES (10)");
  conn.prepared_exec("INSERT INTO addresses (id, address) VALUES (1, x'0123456789012345678901234567890123456789')");
  // No such address, or currency
  EXPECT_THROW(conn.prepared_exec("INSERT INTO rewards_snapshots VALUES (10, 2, 0, x'', x'', x'', x'')"),
               std::exception);
  EXPECT_THROW(conn.prepared_exec("INSERT INTO rewards_snapshots VALUES (10, 1, 7, x'', x'', x'', x'')"),
               std::exception);
  EXPECT_THROW(conn.prepared_exec(
                   "INSERT INTO delayed_payments VALUES (2, 0, x'01', 20, 10, 1, 0, 0, x'')"),
               std::exception);
  EXPECT_THROW(conn.prepared_exec("INSERT INTO rewards_carry VALUES (10, 7, x'01')"), std::exception);
  EXPECT_THROW(conn.prepared_exec("INSERT INTO rewards_carry VALUES (11, 0, x'01')"), std::exception);
  conn.prepared_exec("INSERT INTO rewards_carry VALUES (10, 1, x'01')");
  conn.prepared_exec("INSERT INTO rewards_snapshots VALUES (10, 1, 0, x'', x'', x'', x'')");
  // A referenced address or currency can't be deleted
  EXPECT_THROW(conn.prepared_exec("DELETE FROM addresses WHERE id = 1"), std::exception);
  EXPECT_THROW(conn.prepared_exec("DELETE FROM currencies WHERE id = 0"), std::exception);
  // Deleting a snapshot height deletes its rows
  conn.prepared_exec("DELETE FROM rewards_snapshot_heights WHERE height = 10");
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_snapshots"), 0);
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_carry"), 0);
}

namespace {
struct carry_rewards : cryptonote::RewardsDB {
  using RewardsDB::RewardsDB;
  using RewardsDB::pending_carry;
  using RewardsDB::publish_block;
  using RewardsDB::set_pending_carry;
};

std::map<int64_t, std::string> stored_carries(session::sqlite::Database& sql, int64_t height) {
  std::map<int64_t, std::string> result;
  for (auto [currency, amount] : sql.conn().prepared_results<int64_t, std::string>(
           "SELECT currency, hex(amount) FROM rewards_carry WHERE height = ?", height))
    result[currency] = amount;
  return result;
}
}  // namespace

// A currency's carry is kept at each height like the accrued rows: only a nonzero one has a row
// (in memory, and in a snapshot), and a rewind or a load from a snapshot restores it.
TEST(SQLITE, RewardsCarry)
{
  using cryptonote::FOLD_CURRENCY;
  using cryptonote::SESH_CURRENCY;
  session::sqlite::Database sql{":memory:"};
  std::optional<carry_rewards> rewardsDB;
  rewardsDB.emplace(cryptonote::network_type::FAKECHAIN, sql);
  const oxen::uint128 big{3u, 7u};  // 3*2^64 + 7

  EXPECT_EQ(rewardsDB->pending_carry(FOLD_CURRENCY), oxen::uint128{});
  rewardsDB->set_pending_carry(FOLD_CURRENCY, big);
  rewardsDB->set_pending_carry(SESH_CURRENCY, oxen::uint128{5u});
  EXPECT_EQ(rewardsDB->pending_carry(FOLD_CURRENCY), big);
  rewardsDB->publish_block();  // 1
  EXPECT_EQ(rewardsDB->pending_carry(SESH_CURRENCY), oxen::uint128{5u});
  rewardsDB->set_pending_carry(SESH_CURRENCY, oxen::uint128{});
  rewardsDB->publish_block();  // 2
  EXPECT_EQ(rewardsDB->pending_carry(SESH_CURRENCY), oxen::uint128{});
  EXPECT_EQ(rewardsDB->pending_carry(FOLD_CURRENCY), big);

  while (rewardsDB->height < 60)
    rewardsDB->publish_block();
  EXPECT_EQ(stored_carries(sql, 60), (std::map<int64_t, std::string>{{1, "030000000000000007"}}));

  // A rewind within the in-memory heights
  rewardsDB->set_pending_carry(SESH_CURRENCY, oxen::uint128{9u});
  rewardsDB->publish_block();  // 61
  EXPECT_EQ(rewardsDB->pending_carry(SESH_CURRENCY), oxen::uint128{9u});
  rewardsDB->blockchain_detached(60);
  EXPECT_EQ(rewardsDB->pending_carry(SESH_CURRENCY), oxen::uint128{});
  EXPECT_EQ(rewardsDB->pending_carry(FOLD_CURRENCY), big);

  // Further back than the in-memory heights, from the stored snapshot
  rewardsDB->set_pending_carry(FOLD_CURRENCY, oxen::uint128{});
  while (rewardsDB->height < 100)
    rewardsDB->publish_block();
  EXPECT_EQ(rewardsDB->pending_carry(FOLD_CURRENCY), oxen::uint128{});
  ASSERT_TRUE(rewardsDB->can_restore(60));
  rewardsDB->blockchain_detached(60);
  EXPECT_EQ(rewardsDB->pending_carry(FOLD_CURRENCY), big);

  // And on opening the database again
  rewardsDB.emplace(cryptonote::network_type::FAKECHAIN, sql);
  EXPECT_EQ(rewardsDB->height, 60);
  EXPECT_EQ(rewardsDB->pending_carry(FOLD_CURRENCY), big);
  EXPECT_EQ(rewardsDB->pending_carry(SESH_CURRENCY), oxen::uint128{});
  rewardsDB.reset();

  // A stored zero carry isn't how a zero carry is stored
  sql.conn().prepared_exec("INSERT INTO rewards_carry VALUES (60, 0, x'')");
  try {
    carry_rewards r(cryptonote::network_type::FAKECHAIN, sql);
    ADD_FAILURE() << "a stored zero carry was accepted";
  } catch (const std::exception& e) {
    EXPECT_NE(std::string_view{e.what()}.find("a zero carry has no row"), std::string_view::npos)
        << e.what();
  }
}

namespace {
struct record_rewards : cryptonote::RewardsDB {
  using RewardsDB::RewardsDB;
  using RewardsDB::publish_block;
  using RewardsDB::set_pending_carry;
  using RewardsDB::set_pending_credited;
  using RewardsDB::split_rewards;
};
using block_record = std::vector<cryptonote::RewardsDB::block_reward_record>;

// HF21 from block 10, HF22 from 20, and (with_hf23) HF23 from 30
std::vector<cryptonote::hard_fork> record_forks(bool with_hf23) {
  using cryptonote::hf;
  std::vector<cryptonote::hard_fork> forks{
      {hf::hf7, 0, 0, 0}, {hf::hf21_eth, 0, 10, 0}, {hf::hf22_eth_fixup, 0, 20, 0}};
  if (with_hf23)
    forks.push_back({hf::hf23_larger_pulse, 0, 30, 0});
  return forks;
}

int record_rows(session::sqlite::Database& sql) {
  return sql.conn().prepared_get<int>("SELECT COUNT(*) FROM rewards_block");
}

std::vector<int64_t> snapshot_heights(session::sqlite::Database& sql) {
  std::vector<int64_t> heights;
  for (auto h : sql.conn().prepared_results<int64_t>(
           "SELECT height FROM rewards_snapshot_heights ORDER BY height"))
    heights.push_back(h);
  return heights;
}

// Publishes the next block (before HF23), whose split credits its own height in SESH.
void publish_crediting_height(record_rewards& r) {
  r.set_pending_credited(cryptonote::SESH_CURRENCY, r.height + 1);
  r.publish_block();
}
}  // namespace

// A block's record is what its reward split credited in each currency, and the carry after it.
// Before HF23 it is SESH's alone: the split's credits, whose total is rounded down to atomic units
// at HF21 (where they are milli-atomic).  From HF23 every currency has one, zeros included.
TEST(SQLITE, RewardsBlockRecordEras)
{
  using cryptonote::FOLD_CURRENCY;
  using cryptonote::SESH_CURRENCY;
  using cryptonote::hf;
  test::fakechain_forks forks{record_forks(true)};
  session::sqlite::Database sql{":memory:"};
  record_rewards r{cryptonote::network_type::FAKECHAIN, sql};
  r.full_history = true;
  eth::address a{}, b{};
  a.data_[0] = 0xa;
  b.data_[0] = 0xb;

  while (r.height < 9)
    r.publish_block();
  EXPECT_FALSE(r.block_record(9));
  EXPECT_EQ(record_rows(sql), 0);

  // HF21: 1.5 + 1.7 atomic is 3 credited (not the 1 + 1 of rounding each down)
  cryptonote::block_payments pay;
  pay[a].amount = cryptonote::reward_money::from_intermediate(1'500);
  pay[b].amount = cryptonote::reward_money::from_intermediate(1'700);
  const auto credited21 = r.add_sn_rewards(hf::hf21_eth, pay);
  EXPECT_EQ(credited21, oxen::uint128{3u});
  r.set_pending_credited(SESH_CURRENCY, credited21);
  r.publish_block();  // 10
  EXPECT_EQ(r.block_record(10), (block_record{{SESH_CURRENCY, 3u, 0u}}));

  // A block whose split credits nothing has a record of nothing, as do credits from outside the
  // split (such as the HF21 transition's)
  pay.clear();
  pay[a].amount = cryptonote::reward_money::from_coin(100);
  r.add_sn_rewards(hf::hf21_eth, pay);
  r.publish_block();  // 11
  EXPECT_EQ(r.block_record(11), (block_record{{SESH_CURRENCY, 0u, 0u}}));

  // HF22: atomic credits
  while (r.height < 19)
    r.publish_block();
  pay.clear();
  pay[a].amount = cryptonote::reward_money::from_coin(7);
  pay[b].amount = cryptonote::reward_money::from_coin(5);
  r.set_pending_credited(SESH_CURRENCY, r.add_sn_rewards(hf::hf22_eth_fixup, pay));
  r.publish_block();  // 20
  EXPECT_EQ(r.block_record(20), (block_record{{SESH_CURRENCY, 12u, 0u}}));
  // FOLD, a currency throughout, has no part in a block before HF23
  EXPECT_EQ(sql.conn().prepared_get<int>("SELECT COUNT(*) FROM rewards_block WHERE currency = ?",
                                         static_cast<int>(FOLD_CURRENCY)), 0);

  // HF23: split_rewards' credits, a third of each currency's amount to each of a and b, the rest
  // (and the roundings) carried
  while (r.height < 29)
    r.publish_block();
  const cryptonote::reward_weights weights{{a, cryptonote::REWARD_WEIGHT_WHOLE / 3u},
                                           {b, cryptonote::REWARD_WEIGHT_WHOLE / 3u}};
  const std::vector<oxen::uint128> payouts{oxen::uint128{3'000'000'000u}};
  auto lifetime_rewards = [&](cryptonote::currency_index c) {
    oxen::uint128 total;
    for (const auto& addr : {a, b})
      total += r.currency_wallet_infos(addr).second[c].lifetime_rewards;
    return total;
  };
  block_record previous{{SESH_CURRENCY, 0u, 0u}, {FOLD_CURRENCY, 0u, 0u}};
  for (uint64_t h = 30; h <= 31; h++) {
    const oxen::uint128 rewards_before[2]{lifetime_rewards(SESH_CURRENCY), lifetime_rewards(FOLD_CURRENCY)};
    r.split_rewards(h, payouts, weights);
    r.publish_block();
    auto record = r.block_record(h);
    ASSERT_TRUE(record);
    ASSERT_EQ(record->size(), 2u);
    for (cryptonote::currency_index c : {SESH_CURRENCY, FOLD_CURRENCY}) {
      const auto& rec = (*record)[c];
      EXPECT_EQ(rec.currency, c);
      EXPECT_GT(rec.credited, oxen::uint128{});
      EXPECT_EQ(rec.credited, lifetime_rewards(c) - rewards_before[c]);
      const oxen::uint128 fixed = c == FOLD_CURRENCY ? oxen::fold_base_emission(h - 30) : oxen::uint128{};
      const oxen::uint128 payout = c == SESH_CURRENCY ? payouts[0] : oxen::uint128{};
      EXPECT_EQ(rec.credited, payout + fixed + previous[c].carried - rec.carried) << "currency " << static_cast<int>(c);
    }
    previous = *record;
  }

  // A block that pays nothing still has every currency's record, its carry unchanged
  r.publish_block();  // 32
  EXPECT_EQ(r.block_record(32),
            (block_record{{SESH_CURRENCY, 0u, previous[SESH_CURRENCY].carried},
                          {FOLD_CURRENCY, 0u, previous[FOLD_CURRENCY].carried}}));
  EXPECT_EQ(record_rows(sql), 20 + 3 * 2);
}

// Without full_history a block's record is only held for the in-memory heights processed since the
// rewards were last loaded, and nothing is stored; with it, every block's record from HF21 and every
// snapshot are kept, until a rewind takes them, or a start without it.
TEST(SQLITE, RewardsBlockRecordHistory)
{
  using cryptonote::SESH_CURRENCY;
  test::fakechain_forks forks{record_forks(false)};
  {
    session::sqlite::Database sql{":memory:"};
    std::optional<record_rewards> r;
    r.emplace(cryptonote::network_type::FAKECHAIN, sql);
    while (r->height < 200)
      publish_crediting_height(*r);
    EXPECT_EQ(record_rows(sql), 0);
    EXPECT_EQ(snapshot_heights(sql), (std::vector<int64_t>{60, 120, 180}));
    EXPECT_EQ(r->block_record(200), (block_record{{SESH_CURRENCY, 200u, 0u}}));
    EXPECT_EQ(r->block_record(193), (block_record{{SESH_CURRENCY, 193u, 0u}}));
    EXPECT_FALSE(r->block_record(192));

    // Restored from a snapshot, which has the carry but not what its own block credited
    r->blockchain_detached(180);
    EXPECT_FALSE(r->block_record(180));
    publish_crediting_height(*r);
    EXPECT_EQ(r->block_record(181), (block_record{{SESH_CURRENCY, 181u, 0u}}));

    r.emplace(cryptonote::network_type::FAKECHAIN, sql);
    EXPECT_EQ(r->height, 180);
    EXPECT_FALSE(r->block_record(180));
  }

  session::sqlite::Database sql{":memory:"};
  std::optional<record_rewards> r;
  r.emplace(cryptonote::network_type::FAKECHAIN, sql);
  r->full_history = true;
  while (r->height < 400)
    publish_crediting_height(*r);
  EXPECT_EQ(record_rows(sql), 400 - 9);
  EXPECT_EQ(snapshot_heights(sql), (std::vector<int64_t>{60, 120, 180, 240, 300, 360}));
  EXPECT_FALSE(r->block_record(9));
  EXPECT_EQ(r->block_record(10), (block_record{{SESH_CURRENCY, 10u, 0u}}));
  EXPECT_EQ(r->block_record(250), (block_record{{SESH_CURRENCY, 250u, 0u}}));

  // A rewind deletes the records above where it goes to, within memory or to a snapshot
  r->blockchain_detached(395);
  EXPECT_EQ(record_rows(sql), 395 - 9);
  EXPECT_FALSE(r->block_record(396));
  r->blockchain_detached(240);
  EXPECT_EQ(record_rows(sql), 240 - 9);
  EXPECT_EQ(snapshot_heights(sql), (std::vector<int64_t>{60, 120, 180, 240}));
  EXPECT_EQ(r->block_record(240), (block_record{{SESH_CURRENCY, 240u, 0u}}));
  EXPECT_FALSE(r->block_record(241));

  r.emplace(cryptonote::network_type::FAKECHAIN, sql);
  r->full_history = true;
  EXPECT_EQ(r->block_record(240), (block_record{{SESH_CURRENCY, 240u, 0u}}));

  // Run without it, the stored history goes at the next snapshot
  r->full_history = false;
  while (r->height < 300)
    publish_crediting_height(*r);
  EXPECT_EQ(record_rows(sql), 0);
  EXPECT_EQ(snapshot_heights(sql), (std::vector<int64_t>{180, 240, 300}));
  EXPECT_FALSE(r->block_record(240));
  EXPECT_EQ(r->block_record(300), (block_record{{SESH_CURRENCY, 300u, 0u}}));
}

// The fixup's checksum at the hard-coded snapshot's height is that of the hard-coded snapshot.
TEST(SQLITE, RewardsHardCodedSnapshotChecksum)
{
  namespace snapshots = cryptonote::snapshots;
  // (After HF22, so the stakes and rewards are in the same units)
  ASSERT_EQ(snapshots::height, 2'240'000);
  auto it = std::ranges::find(snapshots::checksums, snapshots::height, &snapshots::checksum_record::height);
  ASSERT_NE(it, snapshots::checksums.end());
  int64_t checksum = 0;
  for (const auto& r : snapshots::batched_payments)
    checksum += static_cast<int64_t>(
        (oxen::uint128{r.lifetime_unlocked_stakes} + oxen::uint128{r.lifetime_rewards}) % snapshots::CSUM_MOD);
  EXPECT_EQ(checksum, it->checksum);
  EXPECT_EQ(snapshots::batched_payments.size(), 1233);
}

// Snapshots are written at heights divisible by STATE_SNAPSHOT_INTERVAL and at archive heights;
// writing one keeps the three newest and those at archive heights the SN archive still keeps.
TEST(SQLITE, RewardsSnapshotRetention)
{
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  cryptonote::block_payments payments;
  payments[eth::address{}].amount = cryptonote::reward_money::from_coin(5);
  rewardsDB.add_sn_rewards(cryptonote::hf::hf21_eth, payments);
  rewardsDB.publish_block();
  while (rewardsDB.height < 20'130)
    rewardsDB.publish_block();

  auto conn = rewardsDB.db.conn();
  std::vector<int64_t> heights;
  for (auto h : conn.prepared_results<int64_t>(
           "SELECT height FROM rewards_snapshot_heights ORDER BY height"))
    heights.push_back(h);
  EXPECT_EQ(heights, (std::vector<int64_t>{10'000, 20'000, 20'040, 20'100}));
  // The deleted snapshots' rows go with them
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_snapshots"), 4);

  // A rewind past the in-memory heights loads a stored snapshot, deleting those above it
  EXPECT_TRUE(rewardsDB.can_restore(20'040));
  rewardsDB.blockchain_detached(20'040);
  EXPECT_EQ(rewardsDB.height, 20'040);
  ASSERT_EQ(rewardsDB.get_accrued_rows().lifetime.size(), 1);
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM rewards_snapshot_heights"), 3);
}

// Changes made while processing a block that isn't then added (such as an alt block's, which the
// SN list discards) never take effect, and a block's exits' delayed payments only come in through
// its add_block.
TEST(SQLITE, RewardsChangesOnlyThroughAddBlock)
{
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  cryptonote::block_payments payments;
  payments[eth::address{}].amount = cryptonote::reward_money::from_coin(5);
  rewardsDB.add_sn_rewards(cryptonote::hf::hf21_eth, payments);
  rewardsDB.discard_pending();
  rewardsDB.publish_block();
  EXPECT_TRUE(rewardsDB.get_accrued_rows().lifetime.empty());

  cryptonote::block b{};
  b.major_version = cryptonote::hf::hf9_service_nodes;
  b.miner_tx.emplace();
  b.miner_tx->vin.push_back(cryptonote::txin_gen{rewardsDB.height + 1});
  service_nodes::block_add_result block_add{};
  auto& exited = block_add.exited_stakes.emplace_back();
  exited.stake.amount = 1000;
  exited.stake.block_height = 2;
  exited.payout_height = rewardsDB.height + 10;
  service_nodes::service_node_list::state_t sn_state{nullptr};
  ASSERT_TRUE(rewardsDB.add_block(b, sn_state, block_add));
  EXPECT_EQ(rewardsDB.height, 2);
  auto delayed = rewardsDB.get_delayed_payments();
  ASSERT_EQ(delayed.size(), 1);
  EXPECT_EQ(delayed[0].amount, 1000u);
  EXPECT_EQ(rewardsDB.db.conn().prepared_get<int>("SELECT COUNT(*) FROM delayed_payments"), 1);
}

// Before HF9 the rewards follow the chain from wherever they were reset to, as the service node
// list does, and carry on from there at HF9.
TEST(SQLITE, RewardsFollowChainBeforeHF9)
{
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  rewardsDB.reset_database(100);
  EXPECT_EQ(rewardsDB.height, 100);

  service_nodes::service_node_list::state_t sn_state{nullptr};
  auto add = [&](cryptonote::hf version, uint64_t height) {
    cryptonote::block b{};
    b.major_version = version;
    b.miner_tx.emplace();
    b.miner_tx->vin.push_back(cryptonote::txin_gen{height});
    return rewardsDB.add_block(b, sn_state, {});
  };
  EXPECT_TRUE(add(cryptonote::hf::hf7, 1));
  EXPECT_EQ(rewardsDB.height, 1);
  EXPECT_TRUE(add(cryptonote::hf::hf7, 2));
  EXPECT_EQ(rewardsDB.height, 2);
  EXPECT_TRUE(add(cryptonote::hf::hf9_service_nodes, 3));
  EXPECT_EQ(rewardsDB.height, 3);
  EXPECT_FALSE(add(cryptonote::hf::hf9_service_nodes, 5));
  EXPECT_EQ(rewardsDB.height, 3);
}

// The in-memory heights answer queries at, and restores to, the most recent heights.
TEST(SQLITE, RewardsHistory)
{
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  eth::address a{}, b{}, never{};
  b.data_[0] = 1;
  never.data_[0] = 2;
  for (int i = 1; i <= 10; i++) {
    cryptonote::block_payments payments;
    payments[a].amount = cryptonote::reward_money::from_coin(1);
    if (i == 6)
      payments[b].amount = cryptonote::reward_money::from_coin(7);
    rewardsDB.add_sn_rewards(cryptonote::hf::hf21_eth, payments);
    rewardsDB.publish_block();
  }

  EXPECT_EQ(rewardsDB.get_accrued_rewards(a).amount.to_coin(), 10);
  ASSERT_TRUE(rewardsDB.get_accrued_rewards(a, 5));
  EXPECT_EQ(rewardsDB.get_accrued_rewards(a, 5)->amount.to_coin(), 5);

  // At the current height, and at a held one: an address with values; one without, which is an
  // authoritative zero, with `found` false; and, at a height not held, nothing known at all.
  for (uint64_t h : {uint64_t{10}, uint64_t{5}}) {
    auto with = rewardsDB.get_accrued_rewards(a, h);
    ASSERT_TRUE(with) << h;
    EXPECT_TRUE(with->found) << h;
    EXPECT_EQ(with->height, h);
    EXPECT_EQ(with->amount.to_coin(), h);

    auto without = rewardsDB.get_accrued_rewards(never, h);
    ASSERT_TRUE(without) << h;
    EXPECT_FALSE(without->found) << h;
    EXPECT_EQ(without->amount.to_coin(), 0);
  }
  EXPECT_FALSE(rewardsDB.get_accrued_rewards(never).found);
  EXPECT_FALSE(rewardsDB.get_accrued_rewards(a, 10 - cryptonote::REWARDS_HISTORY));
  EXPECT_FALSE(rewardsDB.get_accrued_rewards(a, 11));
  // An address that first got values within the held heights has none before then
  EXPECT_FALSE(rewardsDB.get_accrued_rewards(b, 5)->found);
  EXPECT_TRUE(rewardsDB.get_accrued_rewards(b, 6)->found);

  ASSERT_TRUE(rewardsDB.can_restore(5));
  rewardsDB.blockchain_detached(5);
  EXPECT_EQ(rewardsDB.get_accrued_rewards(a).amount.to_coin(), 5);
  EXPECT_FALSE(rewardsDB.get_accrued_rewards(b).found);
  EXPECT_FALSE(rewardsDB.get_accrued_rewards(a, 6));
}

// The legacy tables aren't STRICT, so they can hold values the current tables can't take (such as
// the TEXT addresses of pre-11.4.0 code, beside BLOB ones, as some testnet databases written by
// development builds have).  The migration says where, and leaves the legacy tables as they were.
TEST(SQLITE, LegacyRewardsUnmigratableValue)
{
  session::sqlite::Database sql{":memory:"};
  auto conn = sql.conn();
  conn.sql.exec(R"(
CREATE TABLE batched_payments_accrued(
  address BLOB NOT NULL, amount INTEGER NOT NULL DEFAULT 0, payout_offset INTEGER,
  lifetime_locked_stakes INTEGER NOT NULL DEFAULT 0, lifetime_unlocked_stakes INTEGER NOT NULL DEFAULT 0,
  lifetime_liquidated_stakes INTEGER NOT NULL DEFAULT 0, lifetime_rewards INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(address) CHECK(amount >= 0));
CREATE TABLE batched_payments_accrued_recent(
  address BLOB NOT NULL, amount INTEGER NOT NULL DEFAULT 0, payout_offset INTEGER,
  height INTEGER NOT NULL DEFAULT 0,
  lifetime_locked_stakes INTEGER NOT NULL DEFAULT 0, lifetime_unlocked_stakes INTEGER NOT NULL DEFAULT 0,
  lifetime_liquidated_stakes INTEGER NOT NULL DEFAULT 0, lifetime_rewards INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(height, address) CHECK(amount >= 0));
CREATE TABLE batch_db_info(height INTEGER NOT NULL);
INSERT INTO batch_db_info(height) VALUES(1234);
INSERT INTO batched_payments_accrued (address, amount)
  VALUES (x'0123456789012345678901234567890123456789', 42);
INSERT INTO batched_payments_accrued_recent (address, amount, height)
  VALUES (x'0123456789012345678901234567890123456789', 41, 1200),
         ('0x1111111111111111111111111111111111111111', 9, 1200),
         ('0x2222222222222222222222222222222222222222', 8, 1200);
PRAGMA user_version = 2;
)");

  try {
    cryptonote::RewardsDB rewardsDB(cryptonote::network_type::FAKECHAIN, sql);
    FAIL() << "migration should have failed";
  } catch (const std::exception& e) {
    EXPECT_NE(
        std::string_view{e.what()}.find(
            "Unable to migrate the legacy rewards table batched_payments_accrued_recent: its "
            "address column holds 2 text value(s), where only 'blob' can be migrated"),
        std::string_view::npos)
        << e.what();
  }

  // Everything the attempt did, including creating the tables it was missing, was rolled back
  for (auto table : {"batched_payments_accrued", "batched_payments_accrued_recent", "batch_db_info"})
    EXPECT_TRUE(has_table(sql, table)) << table;
  for (auto table : {"rewards_snapshots", "rewards_snapshot_heights", "batch_db_height",
                     "batched_payments_accrued_archive", "delayed_payments"})
    EXPECT_FALSE(has_table(sql, table)) << table;
  EXPECT_EQ(conn.prepared_get<int>("SELECT COUNT(*) FROM batched_payments_accrued_recent"), 3);
  EXPECT_EQ(conn.prepared_get<int>("SELECT height FROM batch_db_info"), 1234);
}

TEST(SQLITE, NewRewardsFixupVersion)
{
  session::sqlite::Database sql{":memory:"};
  // A database's user_version isn't the rewards' to take, if it already has one of its own
  sql.conn().sql.exec("PRAGMA user_version = 1");
  cryptonote::RewardsDB rewardsDB(cryptonote::network_type::FAKECHAIN, sql);
  EXPECT_EQ(int_property(sql, "rewards_fixup_version"), 3);
  EXPECT_EQ(sql.conn().prepared_get<int>("PRAGMA user_version"), 1);
}

// An ons.db (or lns.db) as left by earlier releases: tables without the ons_ prefix, and the
// settings in a single-row table.
TEST(SQLITE, LegacyONSUpgrade)
{
  session::sqlite::Database sql{":memory:"};
  crypto::ed25519_public_key pk{};
  pk.data_[0] = 0x42;
  auto owner = ons::make_ed25519_owner(pk);
  crypto::hash top_hash{};
  top_hash.data_[0] = 0x99;
  crypto::hash txid{};
  txid.data_[0] = 0x77;
  {
    auto conn = sql.conn();
    conn.sql.exec(R"(
CREATE TABLE owner(id INTEGER PRIMARY KEY AUTOINCREMENT, address BLOB NOT NULL UNIQUE);
CREATE TABLE settings(id INTEGER PRIMARY KEY NOT NULL, top_height INTEGER NOT NULL,
  top_hash VARCHAR NOT NULL, version INTEGER NOT NULL, pruned_height INTEGER NOT NULL DEFAULT 0);
CREATE TABLE mappings(id INTEGER PRIMARY KEY NOT NULL, type INTEGER NOT NULL,
  name_hash VARCHAR NOT NULL, encrypted_value BLOB NOT NULL, txid BLOB NOT NULL,
  owner_id INTEGER NOT NULL REFERENCES owner(id), backup_owner_id INTEGER REFERENCES owner(id),
  update_height INTEGER NOT NULL, expiration_height INTEGER);
CREATE INDEX owner_id_index ON mappings(owner_id);
CREATE INDEX backup_owner_index ON mappings(backup_owner_id);
CREATE UNIQUE INDEX name_type_update ON mappings (name_hash, type, update_height DESC);
CREATE INDEX mapping_type_name_exp ON mappings (type, name_hash, expiration_height DESC);
)");
    conn.prepared_exec("INSERT INTO owner (address) VALUES (?)", tools::span_guts(owner));
    conn.prepared_exec(
        "INSERT INTO settings VALUES (1, 100, ?, 2, 50)", tools::span_guts(top_hash));
    conn.prepared_exec(
        "INSERT INTO mappings VALUES (1, 0, ?, x'00112233', ?, 1, NULL, 10, NULL)",
        std::string(43, 'A') + "=",
        tools::span_guts(txid));
  }

  {
    ons::name_system_db ons;
    ASSERT_TRUE(ons.init(nullptr, cryptonote::network_type::FAKECHAIN, sql));

    for (auto old : {"owner", "mappings", "settings", "ons_settings"})
      EXPECT_FALSE(has_table(sql, old)) << old;
    EXPECT_TRUE(has_table(sql, "ons_owners"));
    EXPECT_TRUE(has_table(sql, "ons_mappings"));
    EXPECT_EQ(sql.conn().prepared_get<int>(
                  "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN "
                  "('owner_id_index', 'backup_owner_index', 'name_type_update', 'mapping_type_name_exp')"),
              0);
    EXPECT_EQ(sql.conn().prepared_get<int>(
                  "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND tbl_name = 'ons_mappings'"
                  " AND name LIKE 'ons_mappings_%'"),
              4);
    // The foreign keys follow the owner table's rename
    EXPECT_NE(sql.conn().prepared_get<std::string>(
                  "SELECT sql FROM sqlite_master WHERE name = 'ons_mappings'").find("ons_owners"),
              std::string::npos);

    EXPECT_EQ(int_property(sql, "ons_top_height"), 100);
    EXPECT_EQ(int_property(sql, "ons_version"), 2);
    EXPECT_EQ(int_property(sql, "ons_pruned_height"), 50);
    auto settings = ons.get_settings();
    ASSERT_TRUE(settings);
    EXPECT_EQ(settings.top_height, 100);
    EXPECT_EQ(settings.top_hash, top_hash);
    EXPECT_EQ(settings.version, 2);

    auto mappings = ons.get_mappings_by_owner(owner);
    ASSERT_EQ(mappings.size(), 1);
    EXPECT_EQ(mappings[0].update_height, 10);
    EXPECT_EQ(mappings[0].txid, txid);
  }
}

// A lifetime value can't go negative: a returned stake with a liquidation of more than the stake
// (which the SN list never makes) is all liquidated, and purging more than is locked leaves nothing
// locked.  Neither rejects the block.
TEST(SQLITE, RewardsLifetimeValuesStopAtZero)
{
  using cryptonote::reward_money;
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  const eth::address addr{};
  cryptonote::stake_returns returns;
  auto& r = returns[{addr, cryptonote::SESH_CURRENCY}];
  r.amount = 5;
  r.liquidation = 2;
  rewardsDB.add_stake_returns(returns);
  rewardsDB.publish_block();

  r.amount = 1;
  rewardsDB.add_stake_returns(returns);
  EXPECT_NO_THROW(rewardsDB.publish_block());
  auto info = rewardsDB.get_accrued_rewards(addr);
  EXPECT_EQ(info.lifetime_unlocked_stakes, reward_money::from_coin(3));
  EXPECT_EQ(info.lifetime_liquidated_stakes, reward_money::from_coin(3));

  service_nodes::block_add_result locked{};
  locked.locked_stakes.push_back({.addr = addr, .amount = 10});
  rewardsDB.submit_stakes_metadata(locked);
  rewardsDB.publish_block();
  service_nodes::block_add_result purged{};
  purged.purged_stakes.push_back({.addr = addr, .amount = 25});
  rewardsDB.submit_stakes_metadata(purged);
  EXPECT_NO_THROW(rewardsDB.publish_block());
  EXPECT_EQ(rewardsDB.get_accrued_rewards(addr).lifetime_locked_stakes, reward_money{});
}

// A stake in a node staked in FOLD (or any currency but SESH) locks, purges, waits as a delayed
// payment and comes back in that currency's rows, with amounts far beyond 2^64, while the SESH
// rows and the (SESH) wallet info of the same address are untouched.
TEST(SQLITE, RewardsStakesInTheirCurrency)
{
  using cryptonote::FOLD_CURRENCY;
  using cryptonote::SESH_CURRENCY;
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  const auto fold = tools::make_from_hex_guts<eth::address>(
          cryptonote::get_config(cryptonote::network_type::FAKECHAIN).ETHEREUM_FOLD_TOKEN);
  ASSERT_EQ(rewardsDB.stake_currency(fold), FOLD_CURRENCY);
  ASSERT_EQ(rewardsDB.stake_currency(eth::address{}), SESH_CURRENCY);
  eth::address unknown{};
  unknown.data_[0] = 0x99;
  EXPECT_THROW(rewardsDB.stake_currency(unknown), std::logic_error);

  eth::address addr{};
  addr.data_[0] = 0x42;
  const oxen::uint128 e18 = 1'000'000'000'000'000'000u;
  auto row = [&](cryptonote::currency_index c) -> std::optional<cryptonote::lifetime_row> {
    for (const auto& [key, r] : rewardsDB.get_accrued_rows().lifetime)
      if (key == cryptonote::lifetime_key{addr, c})
        return r;
    return std::nullopt;
  };

  service_nodes::block_add_result locked{};
  locked.locked_stakes.push_back({.addr = addr, .staking_token = fold, .amount = e18 * 25'000u});
  locked.locked_stakes.push_back({.addr = addr, .amount = 7'000'000'000u});
  rewardsDB.submit_stakes_metadata(locked);
  rewardsDB.publish_block();
  ASSERT_TRUE(row(FOLD_CURRENCY));
  EXPECT_EQ(row(FOLD_CURRENCY)->lifetime_locked_stakes, e18 * 25'000u);
  ASSERT_TRUE(row(SESH_CURRENCY));
  EXPECT_EQ(row(SESH_CURRENCY)->lifetime_locked_stakes, 7'000'000'000u);
  // The wallet info is of SESH alone, and so never sees the FOLD amounts
  auto info = rewardsDB.get_accrued_rewards(addr);
  EXPECT_TRUE(info.found);
  EXPECT_EQ(info.locked_stakes, cryptonote::reward_money::from_coin(7'000'000'000));

  service_nodes::block_add_result purged{};
  purged.purged_stakes.push_back({.addr = addr, .staking_token = fold, .amount = e18 * 5'000u});
  rewardsDB.submit_stakes_metadata(purged);
  rewardsDB.publish_block();
  EXPECT_EQ(row(FOLD_CURRENCY)->lifetime_locked_stakes, e18 * 20'000u);
  EXPECT_EQ(row(SESH_CURRENCY)->lifetime_locked_stakes, 7'000'000'000u);

  // The FOLD stake's exit, with a liquidation, waits as a FOLD delayed payment
  const oxen::uint128 slash = e18 * 1'234u + 5u;
  std::vector<service_nodes::delayed_stake> exits(1);
  exits[0].stake = {.addr = addr,
                    .staking_token = fold,
                    .amount = e18 * 20'000u,
                    .liquidation = slash,
                    .block_height = 7,
                    .tx_index = 1,
                    .contributor_index = 0};
  exits[0].payout_height = 100;
  rewardsDB.add_delayed_payments(exits, rewardsDB.height + 1);
  rewardsDB.publish_block();
  auto delayed = rewardsDB.get_delayed_payments(addr);
  ASSERT_EQ(delayed.size(), 1);
  EXPECT_EQ(delayed[0].currency, FOLD_CURRENCY);
  EXPECT_EQ(delayed[0].amount, e18 * 20'000u);
  EXPECT_EQ(delayed[0].liquidation, slash);
  EXPECT_EQ(rewardsDB.get_accrued_rewards(addr).timelocked_stakes, cryptonote::reward_money{});

  // Its payout returns it to the FOLD row, less the liquidation, which is liquidated there
  auto due = rewardsDB.delayed_payments_due(100);
  ASSERT_EQ(due.size(), 1);
  EXPECT_EQ(due.begin()->first, (cryptonote::lifetime_key{addr, FOLD_CURRENCY}));
  rewardsDB.add_stake_returns(due);
  rewardsDB.publish_block();
  EXPECT_EQ(row(FOLD_CURRENCY)->lifetime_unlocked_stakes, e18 * 20'000u - slash);
  EXPECT_EQ(row(FOLD_CURRENCY)->lifetime_liquidated_stakes, slash);
  EXPECT_EQ(row(SESH_CURRENCY)->lifetime_unlocked_stakes, 0u);
  EXPECT_EQ(row(SESH_CURRENCY)->lifetime_liquidated_stakes, 0u);
  EXPECT_EQ(rewardsDB.get_accrued_rewards(addr).amount, cryptonote::reward_money{});
}

// A claim's balances: one per currency where the address's (unlocked stakes + rewards) isn't 0,
// ascending by token address, which isn't currency index order (FOLD's address sorts before
// SESH's).
TEST(SQLITE, RewardsClaimBalances)
{
  using cryptonote::FOLD_CURRENCY;
  using cryptonote::SESH_CURRENCY;
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  const auto& netconf = cryptonote::get_config(cryptonote::network_type::FAKECHAIN);
  const auto sesh = tools::make_from_hex_guts<eth::address>(netconf.ETHEREUM_SESH_TOKEN);
  const auto fold = tools::make_from_hex_guts<eth::address>(netconf.ETHEREUM_FOLD_TOKEN);
  ASSERT_TRUE(std::ranges::lexicographical_compare(fold.data_, sesh.data_));

  eth::address a{}, b{};
  a.data_[0] = 0xa;
  b.data_[0] = 0xb;
  const oxen::uint128 e18 = 1'000'000'000'000'000'000u;

  cryptonote::block_payments rewards;
  rewards[a].amount = cryptonote::reward_money::from_coin(70);
  rewardsDB.add_sn_rewards(cryptonote::hf::hf22_eth_fixup, rewards);
  cryptonote::stake_returns returns;
  returns[{a, SESH_CURRENCY}].amount = 30;
  returns[{a, FOLD_CURRENCY}] = {.amount = e18 * 5u, .liquidation = 7u};
  rewardsDB.add_stake_returns(returns);
  // Locked stakes alone are nothing to claim
  service_nodes::block_add_result locked{};
  locked.locked_stakes.push_back({.addr = b, .staking_token = fold, .amount = e18});
  rewardsDB.submit_stakes_metadata(locked);
  rewardsDB.publish_block();

  auto claim = rewardsDB.claim_balances(a, rewardsDB.height);
  ASSERT_TRUE(claim);
  EXPECT_EQ(*claim,
            (std::vector<cryptonote::claim_balance>{{fold, e18 * 5u - 7u}, {sesh, 100u}}));
  claim = rewardsDB.claim_balances(b, rewardsDB.height);
  ASSERT_TRUE(claim);
  EXPECT_TRUE(claim->empty());
  EXPECT_FALSE(rewardsDB.claim_balances(a, rewardsDB.height + 1000));
}

// An address's per-currency wallet info: every currency, 0 where it has nothing; FOLD-scale
// amounts; a FOLD delayed payment counted as timelocked in FOLD; SESH's agreeing with the SESH
// wallet_info.
TEST(SQLITE, RewardsCurrencyWalletInfos)
{
  using cryptonote::FOLD_CURRENCY;
  using cryptonote::SESH_CURRENCY;
  // At HF22 throughout, where rewards are atomic (before it, milli-atomic)
  test::fakechain_forks forks{{{cryptonote::hf::hf22_eth_fixup, 0, 0, 0}}};
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  const auto& netconf = cryptonote::get_config(cryptonote::network_type::FAKECHAIN);
  const auto sesh = tools::make_from_hex_guts<eth::address>(netconf.ETHEREUM_SESH_TOKEN);
  const auto fold = tools::make_from_hex_guts<eth::address>(netconf.ETHEREUM_FOLD_TOKEN);
  const oxen::uint128 e18 = 1'000'000'000'000'000'000u;
  eth::address a{}, b{};
  a.data_[0] = 0xa;
  b.data_[0] = 0xb;

  // a: SESH stake and rewards; a FOLD stake partly returned, and an exit waiting in delayed payments
  service_nodes::block_add_result locked{};
  locked.locked_stakes.push_back({.addr = a, .amount = 20'000'000'000'000u});
  locked.locked_stakes.push_back({.addr = a, .staking_token = fold, .amount = e18 * 25'000u});
  rewardsDB.submit_stakes_metadata(locked);
  cryptonote::block_payments rewards;
  rewards[a].amount = cryptonote::reward_money::from_coin(70);
  rewardsDB.add_sn_rewards(cryptonote::hf::hf22_eth_fixup, rewards);
  cryptonote::stake_returns returns;
  returns[{a, FOLD_CURRENCY}] = {.amount = e18 * 5'000u, .liquidation = 3u};
  rewardsDB.add_stake_returns(returns);
  std::vector<service_nodes::delayed_stake> exits(1);
  exits[0].stake = {.addr = a, .staking_token = fold, .amount = e18 * 20'000u,
                    .liquidation = 11u, .block_height = 9, .tx_index = 0, .contributor_index = 0};
  exits[0].payout_height = 1000;
  rewardsDB.add_delayed_payments(exits, rewardsDB.height + 1);
  // b: SESH rewards only
  rewards.clear();
  rewards[b].amount = cryptonote::reward_money::from_coin(5);
  rewardsDB.add_sn_rewards(cryptonote::hf::hf22_eth_fixup, rewards);
  rewardsDB.publish_block();

  auto infos = rewardsDB.currency_wallet_infos(a, rewardsDB.height);
  ASSERT_TRUE(infos);
  ASSERT_EQ(infos->size(), 2u);
  const auto& s = (*infos)[SESH_CURRENCY];
  const auto& f = (*infos)[FOLD_CURRENCY];
  EXPECT_EQ(s.token, sesh);
  EXPECT_EQ(s.claimable, 70u);
  EXPECT_EQ(s.lifetime_locked_stakes, 20'000'000'000'000u);
  EXPECT_EQ(s.locked_stakes, 20'000'000'000'000u);
  EXPECT_EQ(s.timelocked_stakes, 0u);
  EXPECT_EQ(f.token, fold);
  EXPECT_EQ(f.lifetime_locked_stakes, e18 * 25'000u);
  EXPECT_EQ(f.lifetime_unlocked_stakes, e18 * 5'000u - 3u);
  EXPECT_EQ(f.lifetime_liquidated_stakes, 3u);
  EXPECT_EQ(f.claimable, e18 * 5'000u - 3u);
  EXPECT_EQ(f.locked_stakes, e18 * 20'000u);
  EXPECT_EQ(f.timelocked_stakes, e18 * 20'000u - 11u);

  // SESH's agrees with the (SESH) wallet_info
  const auto w = rewardsDB.get_accrued_rewards(a);
  EXPECT_EQ(s.claimable, w.amount.to_coin());
  EXPECT_EQ(s.lifetime_rewards, w.lifetime_rewards.to_coin());
  EXPECT_EQ(s.locked_stakes, w.locked_stakes.to_coin());

  // A currency it has nothing in is all zeros
  auto infos_b = rewardsDB.currency_wallet_infos(b, rewardsDB.height);
  ASSERT_TRUE(infos_b);
  EXPECT_EQ((*infos_b)[SESH_CURRENCY].claimable, 5u);
  EXPECT_EQ((*infos_b)[FOLD_CURRENCY],
            (cryptonote::RewardsDB::currency_wallet_info{.currency = FOLD_CURRENCY, .token = fold}));

  EXPECT_TRUE(s.found);
  EXPECT_TRUE(f.found);
  EXPECT_TRUE((*infos_b)[SESH_CURRENCY].found);

  auto [h, current] = rewardsDB.currency_wallet_infos(a);
  EXPECT_EQ(h, rewardsDB.height);
  EXPECT_EQ(current, *infos);

  auto all = rewardsDB.all_accrued_values();
  EXPECT_EQ(all.height, rewardsDB.height);
  EXPECT_TRUE(all.oxen.empty());
  ASSERT_EQ(all.eth.size(), 2u);
  for (const auto& [addr, i] : all.eth)
    EXPECT_EQ(i, addr == a ? *infos : *infos_b);

  EXPECT_FALSE(rewardsDB.currency_wallet_infos(a, rewardsDB.height + 1000));
}

// Before HF22 the stored rewards are milli-atomic, and come out atomic, as the wallet_info's do
TEST(SQLITE, RewardsCurrencyWalletInfosBeforeHF22)
{
  test::fakechain_forks forks{{{cryptonote::hf::hf21_eth, 0, 0, 0}}};
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");
  eth::address a{};
  a.data_[0] = 0xa;
  cryptonote::block_payments rewards;
  rewards[a].amount = cryptonote::reward_money::from_coin(70);
  rewardsDB.add_sn_rewards(cryptonote::hf::hf21_eth, rewards);
  rewardsDB.publish_block();
  auto infos = rewardsDB.currency_wallet_infos(a, rewardsDB.height);
  ASSERT_TRUE(infos);
  EXPECT_EQ((*infos)[cryptonote::SESH_CURRENCY].lifetime_rewards, 70u);
  EXPECT_EQ((*infos)[cryptonote::SESH_CURRENCY].claimable,
            rewardsDB.get_accrued_rewards(a).amount.to_coin());
}

TEST(SQLITE, AddressModulus)
{
  cryptonote::address_parse_info wallet_address;
  cryptonote::get_account_address_from_str(wallet_address, cryptonote::network_type::TESTNET, "T6TzkJb5EiASaCkcH7idBEi1HSrpSQJE1Zq3aL65ojBMPZvqHNYPTL56i3dncGVNEYCG5QG5zrBmRiVwcg6b1cRM1SRNqbp44");

  EXPECT_EQ(wallet_address.address.modulus(10), 0);
  EXPECT_EQ(wallet_address.address.modulus(100), 90);

  EXPECT_EQ(wallet_address.address.next_payout_height(50, 100), 90);
  EXPECT_EQ(wallet_address.address.next_payout_height(100, 100), 190);
}

TEST(SQLITE, AddSNRewards)
{
  test::RewardsDBTest rewardsDB(cryptonote::network_type::FAKECHAIN, ":memory:");

  EXPECT_EQ(rewardsDB.batching_count(), 0);

  cryptonote::block_payments t1;

  cryptonote::address_parse_info wallet_address;

  cryptonote::get_account_address_from_str(wallet_address, cryptonote::network_type::FAKECHAIN, "LCFxT37LAogDn1jLQKf4y7aAqfi21DjovX9qyijaLYQSdrxY1U5VGcnMJMjWrD9RhjeK5Lym67wZ73uh9AujXLQ1RKmXEyL");

  t1[wallet_address.address].amount = cryptonote::reward_money::from_intermediate(16'500000001'789/2);

  EXPECT_NO_THROW(rewardsDB.add_sn_rewards(cryptonote::hf::hf19_reward_batching, t1));
  // Pending until the block is published
  EXPECT_EQ(rewardsDB.batching_count(), 0);
  rewardsDB.publish_block();
  EXPECT_EQ(rewardsDB.batching_count(), 1);

  std::vector<cryptonote::batch_sn_payment> p1;
  const auto expected_payout = wallet_address.address.next_payout_height(0, cryptonote::config::mainnet::config.BATCHING_INTERVAL);
  p1 = rewardsDB.get_sn_payments(expected_payout - 1);
  EXPECT_EQ(p1.size(), 0);

  std::vector<cryptonote::batch_sn_payment> p2;
  p2 = rewardsDB.get_sn_payments(expected_payout);
  EXPECT_EQ(p2.size(), 1);
  // We shouldn't get a fractional atomic OXEN amount in the payment amount:
  auto expected_amount = cryptonote::reward_money::from_coin(8'250000000);
  EXPECT_EQ(p2[0].amount, expected_amount);

  // Pay an amount less than the database expects and test for failure
  std::vector<cryptonote::batch_sn_payment> t2;
  t2.emplace_back(wallet_address.address, expected_amount - cryptonote::reward_money::from_coin(1));
  EXPECT_FALSE(rewardsDB.save_payments(expected_payout, t2));

  // Pay the amount back out and expect the database to be empty
  std::vector<cryptonote::batch_sn_payment> t3;
  t3.emplace_back(wallet_address.address, expected_amount);
  EXPECT_TRUE(rewardsDB.save_payments(expected_payout, t3));
  rewardsDB.publish_block();
  EXPECT_EQ(rewardsDB.batching_count(), 0);
}

TEST(SQLITE, CalculateRewards)
{
  test::RewardsDBTest rewardsDB(cryptonote::network_type::TESTNET, ":memory:");
  auto reward = cryptonote::reward_money::from_coin(200);
  auto hf_version = cryptonote::hf::hf19_reward_batching;

  // Check that a single contributor receives 100% of the block reward
  cryptonote::block_payments rewards;
  cryptonote::address_parse_info first_address{};
  cryptonote::get_account_address_from_str(first_address, cryptonote::network_type::TESTNET, "T6TzkJb5EiASaCkcH7idBEi1HSrpSQJE1Zq3aL65ojBMPZvqHNYPTL56i3dncGVNEYCG5QG5zrBmRiVwcg6b1cRM1SRNqbp44");
  {
    service_nodes::service_node_info single_contributor{};
    single_contributor.version = service_nodes::service_node_info::version_t::v7_decommission_reason;
    auto& contributor = single_contributor.contributors.emplace_back();
    single_contributor.fee = service_nodes::fee_portions{0};
    contributor.address = first_address.address;
    contributor.reserved = 0;
    contributor.amount = reward.to_coin();
    single_contributor.staking_requirement = contributor.amount;

    rewardsDB.add_rewards(hf_version, reward, single_contributor, rewards);
    EXPECT_EQ(rewards[first_address.address].amount.to_coin(), reward.to_coin());
  }

  // Check that 3 contributor receives their portion of the block reward
  service_nodes::service_node_info multiple_contributors{};
  multiple_contributors.version = service_nodes::service_node_info::version_t::v7_decommission_reason;
  auto& contributor1 = multiple_contributors.contributors.emplace_back();
  contributor1.address = first_address.address;
  contributor1.reserved = 0;
  contributor1.amount = 33;
  cryptonote::address_parse_info second_address{};
  cryptonote::get_account_address_from_str(second_address, cryptonote::network_type::TESTNET, "T6SjALssDNvPZnTnV7vr459SX632c4X5qjLKfHfzvS32RPuhH3vnJmP9fyiD6ZiMu4XPk8ofH95mNRDg5bUPWkmq1LGAnyP3B");
  auto& contributor2 = multiple_contributors.contributors.emplace_back();
  contributor2.address = second_address.address;
  contributor2.reserved = 0;
  contributor2.amount = 33;
  cryptonote::address_parse_info third_address{};
  cryptonote::get_account_address_from_str(third_address, cryptonote::network_type::TESTNET, "T6SkkovCyLWViVDMgeJoF7X4vFrHnKX5jXyktaoGmRuNTdoFEx1xXu1joXdmeH9mx2LLNPq998fKKcsAHwdRJWhk126SapptR");
  auto& contributor3 = multiple_contributors.contributors.emplace_back();
  contributor3.address = third_address.address;
  contributor3.reserved = 0;
  contributor3.amount = 34;
  for (const auto& c : multiple_contributors.contributors)
      multiple_contributors.staking_requirement += c.amount;

  rewards.clear();
  rewardsDB.add_rewards(hf_version, reward, multiple_contributors, rewards);

  auto& a1 = first_address.address;
  auto& a2 = second_address.address;
  auto& a3 = third_address.address;
  EXPECT_EQ(rewards[a1].amount.to_coin(), 66);
  EXPECT_EQ(rewards[a2].amount.to_coin(), 66);
  EXPECT_EQ(rewards[a3].amount.to_coin(), 68);

  // Check that 3 contributors receives their portion of the block reward when the operator takes a 10% fee
  multiple_contributors.fee = service_nodes::fee_portions{cryptonote::old::STAKING_PORTIONS/10};
  multiple_contributors.operator_address = first_address.address;
  reward = cryptonote::reward_money::from_coin(1000);
  rewards.clear();
  rewardsDB.add_rewards(hf_version, reward, multiple_contributors, rewards);
  // Operator gets 10%, remainder split among operator and contributors:
  EXPECT_EQ(rewards[a1].amount.to_coin(), 99 + 297); // fee + share
  EXPECT_EQ(rewards[a2].amount.to_coin(), 297);
  EXPECT_EQ(rewards[a3].amount.to_coin(), 306);
}
